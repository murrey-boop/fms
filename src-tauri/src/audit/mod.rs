//! Append-only hash-chained audit log, verification, encrypted export, and CSV/PDF output.

use crate::crypto::{self, FileMetadata};
use crate::drive::{DriveApi, NewDriveFile};
use crate::sync;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    #[error("drive error: {0}")]
    Drive(#[from] crate::drive::DriveError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub event: String,
    pub object_ref: Option<String>,
    pub result: String,
    pub details: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AuditVerification {
    pub valid: bool,
    pub checked_entries: usize,
    pub broken_at_id: Option<i64>,
}

#[derive(Serialize)]
struct CanonicalAuditPayload<'a> {
    ts: i64,
    actor: &'a str,
    event: &'a str,
    object_ref: Option<&'a str>,
    result: &'a str,
    details: Option<&'a str>,
}

pub fn default_actor() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "local-user".to_string());
    format!("{user}@vault-sync")
}

pub fn append_audit_entry(
    conn: &Connection,
    ts: i64,
    actor: &str,
    event: &str,
    object_ref: Option<&str>,
    result: &str,
    details: Option<&str>,
) -> Result<AuditEntry, AuditError> {
    let prev_hash: String = conn
        .query_row(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| GENESIS_HASH.to_string());

    let entry_hash = compute_entry_hash(&prev_hash, ts, actor, event, object_ref, result, details)?;
    conn.execute(
        "INSERT INTO audit_log (ts, actor, event, object_ref, result, details, prev_hash, entry_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            ts,
            actor,
            event,
            object_ref,
            result,
            details,
            prev_hash,
            entry_hash
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok(AuditEntry {
        id,
        ts,
        actor: actor.to_string(),
        event: event.to_string(),
        object_ref: object_ref.map(ToString::to_string),
        result: result.to_string(),
        details: details.map(ToString::to_string),
        prev_hash,
        entry_hash,
    })
}

pub fn list_audit_entries(conn: &Connection, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, prev_hash, entry_hash
         FROM audit_log ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], map_audit_row)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(AuditError::from)
}

pub fn verify_audit_chain(conn: &Connection) -> Result<AuditVerification, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, prev_hash, entry_hash
         FROM audit_log ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_audit_row)?;

    let mut expected_prev = GENESIS_HASH.to_string();
    let mut checked_entries = 0usize;
    for row in rows {
        let entry = row?;
        checked_entries += 1;
        if entry.prev_hash != expected_prev {
            return Ok(AuditVerification {
                valid: false,
                checked_entries,
                broken_at_id: Some(entry.id),
            });
        }
        let recomputed = compute_entry_hash(
            &entry.prev_hash,
            entry.ts,
            &entry.actor,
            &entry.event,
            entry.object_ref.as_deref(),
            &entry.result,
            entry.details.as_deref(),
        )?;
        if entry.entry_hash != recomputed {
            return Ok(AuditVerification {
                valid: false,
                checked_entries,
                broken_at_id: Some(entry.id),
            });
        }
        expected_prev = entry.entry_hash;
    }

    Ok(AuditVerification {
        valid: true,
        checked_entries,
        broken_at_id: None,
    })
}

pub fn export_audit_csv(conn: &Connection) -> Result<String, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, prev_hash, entry_hash
         FROM audit_log ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_audit_row)?;
    let mut out = String::from("id,ts,actor,event,object_ref,result,details,prev_hash,entry_hash\n");
    for row in rows {
        let e = row?;
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            e.id,
            e.ts,
            csv_escape(&e.actor),
            csv_escape(&e.event),
            csv_escape(e.object_ref.as_deref().unwrap_or("")),
            csv_escape(&e.result),
            csv_escape(e.details.as_deref().unwrap_or("")),
            csv_escape(&e.prev_hash),
            csv_escape(&e.entry_hash),
        ));
    }
    Ok(out)
}

pub fn export_audit_pdf(conn: &Connection) -> Result<Vec<u8>, AuditError> {
    let verification = verify_audit_chain(conn)?;
    let entries = list_audit_entries(conn, 200)?;
    let mut lines = vec![
        "Vault Sync Audit Log Export".to_string(),
        format!(
            "Chain valid: {} (checked {} entries)",
            verification.valid, verification.checked_entries
        ),
        String::new(),
    ];
    for e in entries.into_iter().rev() {
        lines.push(format!(
            "#{} ts={} event={} actor={} ref={} res={}",
            e.id,
            e.ts,
            e.event,
            e.actor,
            e.object_ref.as_deref().unwrap_or("-"),
            e.result
        ));
    }
    Ok(render_minimal_pdf(&lines))
}

pub async fn upload_audit_segment<D: DriveApi>(
    conn: &Connection,
    drive: &D,
    audit_folder_id: &str,
    master_key: &[u8; 32],
    now: i64,
) -> Result<usize, AuditError> {
    let entries = list_audit_entries(conn, 1000)?;
    let count = entries.len();
    let payload = serde_json::to_vec(&entries)?;
    let audit_key = crypto::derive_subkey(master_key, b"audit")?;
    let meta = FileMetadata {
        rel_path: format!("_meta/audit/audit-{now}.json"),
        original_name: format!("audit-{now}.json"),
        size: payload.len() as u64,
        plaintext_mtime: now,
        plaintext_hash: sync::hash_bytes(&payload),
    };
    let encrypted = crypto::encrypt_file(&audit_key, &meta, &payload)?;
    drive
        .upload_resumable(
            NewDriveFile::named_blob(format!("audit-{now}.vaud"), audit_folder_id),
            encrypted.bytes,
        )
        .await?;
    Ok(count)
}

fn compute_entry_hash(
    prev_hash: &str,
    ts: i64,
    actor: &str,
    event: &str,
    object_ref: Option<&str>,
    result: &str,
    details: Option<&str>,
) -> Result<String, AuditError> {
    let canonical = serde_json::to_string(&CanonicalAuditPayload {
        ts,
        actor,
        event,
        object_ref,
        result,
        details,
    })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> Result<AuditEntry, rusqlite::Error> {
    Ok(AuditEntry {
        id: row.get(0)?,
        ts: row.get(1)?,
        actor: row.get(2)?,
        event: row.get(3)?,
        object_ref: row.get(4)?,
        result: row.get(5)?,
        details: row.get(6)?,
        prev_hash: row.get(7)?,
        entry_hash: row.get(8)?,
    })
}

fn csv_escape(input: &str) -> String {
    if input.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", input.replace('"', "\"\""))
    } else {
        input.to_string()
    }
}

fn render_minimal_pdf(lines: &[String]) -> Vec<u8> {
    let mut stream = String::from("BT\n/F1 10 Tf\n40 760 Td\n14 TL\n");
    for line in lines.iter().take(48) {
        let escaped = line
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        stream.push_str(&format!("({escaped}) Tj T*\n"));
    }
    stream.push_str("ET\n");

    let objects = [
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n".to_string(),
        "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n".to_string(),
        "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n".to_string(),
        format!(
            "4 0 obj << /Length {} >> stream\n{stream}endstream endobj\n",
            stream.len()
        ),
        "5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n".to_string(),
    ];

    let mut pdf = Vec::from(&b"%PDF-1.4\n"[..]);
    let mut offsets = Vec::with_capacity(objects.len());
    for obj in &objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer << /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

#[cfg(test)]
mod tests {
    use super::{append_audit_entry, export_audit_csv, export_audit_pdf, verify_audit_chain};
    use crate::db;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("audit.db"), &[0x12u8; 32]).expect("open");

        append_audit_entry(&conn, 100, "alice", "vault_created", None, "ok", None).expect("e1");
        append_audit_entry(&conn, 101, "alice", "unlock", None, "ok", None).expect("e2");
        append_audit_entry(
            &conn,
            102,
            "alice",
            "file_created",
            Some("clients/deed.pdf"),
            "ok",
            None,
        )
        .expect("e3");

        let ok = verify_audit_chain(&conn).expect("verify");
        assert!(ok.valid);
        assert_eq!(ok.checked_entries, 3);

        let csv = export_audit_csv(&conn).expect("csv");
        assert!(csv.contains("vault_created"));
        let pdf = export_audit_pdf(&conn).expect("pdf");
        assert!(pdf.starts_with(b"%PDF-1.4"));

        // Tamper with middle entry
        conn.execute(
            "UPDATE audit_log SET event = 'tampered' WHERE id = 2",
            [],
        )
        .expect("tamper");
        let tampered = verify_audit_chain(&conn).expect("verify tampered");
        assert!(!tampered.valid);
        assert_eq!(tampered.broken_at_id, Some(2));
    }
}
