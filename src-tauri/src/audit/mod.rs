//! Append-only hash-chained audit log, verification, encrypted export, and CSV/PDF output.

use crate::crypto::{self, FileMetadata};
use crate::drive::{DriveApi, NewDriveFile};
use crate::sync;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Legacy (pre-hardening) unkeyed BLAKE3 chain entries.
pub const LEGACY_CHAIN_VERSION: u32 = 1;
/// Current keyed BLAKE3 chain entries using the `audit` HKDF subkey.
pub const CURRENT_CHAIN_VERSION: u32 = 2;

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
    #[error("vault audit key is required to verify keyed audit entries")]
    KeyRequired,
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
    pub chain_version: u32,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct AuditVerification {
    pub valid: bool,
    pub checked_entries: usize,
    pub broken_at_id: Option<i64>,
    pub chain_head: String,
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

#[derive(Serialize)]
struct CanonicalAuditPayloadV2<'a> {
    chain_version: u32,
    ts: i64,
    actor: &'a str,
    event: &'a str,
    object_ref: Option<&'a str>,
    result: &'a str,
    details: Option<&'a str>,
}

/// Derives the audit chain key from the unlocked vault master key.
pub fn audit_key_from_master(
    master_key: &[u8; 32],
) -> Result<zeroize::Zeroizing<[u8; 32]>, AuditError> {
    Ok(crypto::derive_subkey(master_key, b"audit")?)
}

pub fn default_actor() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "local-user".to_string());
    format!("{user}@vault-sync")
}

#[allow(clippy::too_many_arguments)]
pub fn append_audit_entry(
    conn: &Connection,
    audit_key: &[u8; 32],
    ts: i64,
    actor: &str,
    event: &str,
    object_ref: Option<&str>,
    result: &str,
    details: Option<&str>,
) -> Result<AuditEntry, AuditError> {
    migrate_legacy_audit_chain(conn, audit_key)?;
    let prev_hash: String = conn
        .query_row(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| GENESIS_HASH.to_string());

    let entry_hash = compute_entry_hash_v2(
        audit_key, &prev_hash, ts, actor, event, object_ref, result, details,
    )?;
    conn.execute(
        "INSERT INTO audit_log (ts, actor, event, object_ref, result, details, chain_version, prev_hash, entry_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            ts,
            actor,
            event,
            object_ref,
            result,
            details,
            CURRENT_CHAIN_VERSION as i64,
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
        chain_version: CURRENT_CHAIN_VERSION,
        prev_hash,
        entry_hash,
    })
}

/// Re-chains legacy unkeyed entries (chain version 1) into the current keyed
/// chain (version 2) using the audit subkey. Returns the number of rows
/// migrated.
pub fn migrate_legacy_audit_chain(
    conn: &Connection,
    audit_key: &[u8; 32],
) -> Result<usize, AuditError> {
    let legacy_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE chain_version <> ?1",
        [CURRENT_CHAIN_VERSION as i64],
        |row| row.get(0),
    )?;
    if legacy_count == 0 {
        return Ok(0);
    }

    let transaction = conn.unchecked_transaction()?;
    let mut stmt = transaction.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details
         FROM audit_log ORDER BY id ASC",
    )?;
    type LegacyAuditRow = (
        i64,
        i64,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
    );
    let rows: Vec<LegacyAuditRow> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut prev_hash = GENESIS_HASH.to_string();
    for (id, ts, actor, event, object_ref, result, details) in &rows {
        let entry_hash = compute_entry_hash_v2(
            audit_key,
            &prev_hash,
            *ts,
            actor,
            event,
            object_ref.as_deref(),
            result,
            details.as_deref(),
        )?;
        transaction.execute(
            "UPDATE audit_log SET chain_version = ?1, prev_hash = ?2, entry_hash = ?3 WHERE id = ?4",
            params![CURRENT_CHAIN_VERSION as i64, prev_hash, entry_hash, id],
        )?;
        prev_hash = entry_hash;
    }
    transaction.commit()?;
    Ok(rows.len())
}

pub fn list_audit_entries(conn: &Connection, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, chain_version, prev_hash, entry_hash
         FROM audit_log ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], map_audit_row)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(AuditError::from)
}

/// Lists audit entries oldest-first (for exporting to Drive segments).
pub fn list_audit_entries_ascending(conn: &Connection) -> Result<Vec<AuditEntry>, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, chain_version, prev_hash, entry_hash
         FROM audit_log ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_audit_row)?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(AuditError::from)
}

/// Inserts encrypted-segment audit entries into a restored database, keeping
/// their original ids and hashes so the keyed hash chain verifies unchanged.
/// Existing rows are left intact, making repeated restores idempotent.
pub fn restore_audit_entries(
    conn: &Connection,
    entries: &[AuditEntry],
) -> Result<usize, AuditError> {
    let transaction = conn.unchecked_transaction()?;
    let mut inserted = 0usize;
    for entry in entries {
        inserted += transaction.execute(
            "INSERT OR IGNORE INTO audit_log
               (id, ts, actor, event, object_ref, result, details, chain_version, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.id,
                entry.ts,
                entry.actor,
                entry.event,
                entry.object_ref,
                entry.result,
                entry.details,
                entry.chain_version as i64,
                entry.prev_hash,
                entry.entry_hash,
            ],
        )?;
    }
    transaction.commit()?;
    Ok(inserted)
}

pub fn audit_chain_head(conn: &Connection) -> Result<String, AuditError> {
    let head: Option<String> = conn
        .query_row(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .ok();
    Ok(head.unwrap_or_else(|| GENESIS_HASH.to_string()))
}

pub fn verify_audit_chain(
    conn: &Connection,
    audit_key: Option<&[u8; 32]>,
) -> Result<AuditVerification, AuditError> {
    let chain_head = audit_chain_head(conn)?;
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, chain_version, prev_hash, entry_hash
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
                chain_head,
            });
        }
        let recomputed = match entry.chain_version {
            LEGACY_CHAIN_VERSION => compute_entry_hash_v1(
                &entry.prev_hash,
                entry.ts,
                &entry.actor,
                &entry.event,
                entry.object_ref.as_deref(),
                &entry.result,
                entry.details.as_deref(),
            )?,
            CURRENT_CHAIN_VERSION => {
                let key = audit_key.ok_or(AuditError::KeyRequired)?;
                compute_entry_hash_v2(
                    key,
                    &entry.prev_hash,
                    entry.ts,
                    &entry.actor,
                    &entry.event,
                    entry.object_ref.as_deref(),
                    &entry.result,
                    entry.details.as_deref(),
                )?
            }
            _ => {
                return Ok(AuditVerification {
                    valid: false,
                    checked_entries,
                    broken_at_id: Some(entry.id),
                    chain_head,
                })
            }
        };
        if entry.entry_hash != recomputed {
            return Ok(AuditVerification {
                valid: false,
                checked_entries,
                broken_at_id: Some(entry.id),
                chain_head,
            });
        }
        expected_prev = entry.entry_hash;
    }

    Ok(AuditVerification {
        valid: true,
        checked_entries,
        broken_at_id: None,
        chain_head,
    })
}

pub fn export_audit_csv(
    conn: &Connection,
    audit_key: Option<&[u8; 32]>,
) -> Result<String, AuditError> {
    let _ = verify_audit_chain(conn, audit_key);
    let chain_head = audit_chain_head(conn)?;
    let mut stmt = conn.prepare(
        "SELECT id, ts, COALESCE(actor, ''), event, object_ref, COALESCE(result, ''), details, chain_version, prev_hash, entry_hash
         FROM audit_log ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], map_audit_row)?;
    let mut out = String::from(
        "id,ts,actor,event,object_ref,result,details,chain_version,prev_hash,entry_hash,chain_head\n",
    );
    let mut out_entries = String::new();
    for row in rows {
        let e = row?;
        out_entries.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            e.id,
            e.ts,
            csv_escape(&e.actor),
            csv_escape(&e.event),
            csv_escape(e.object_ref.as_deref().unwrap_or("")),
            csv_escape(&e.result),
            csv_escape(e.details.as_deref().unwrap_or("")),
            e.chain_version,
            csv_escape(&e.prev_hash),
            csv_escape(&e.entry_hash),
            csv_escape(&chain_head),
        ));
    }
    out.push_str(&out_entries);
    Ok(out)
}

pub fn export_audit_pdf(
    conn: &Connection,
    audit_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>, AuditError> {
    let verification = verify_audit_chain(conn, audit_key)?;
    let entries = list_audit_entries(conn, 200)?;
    let mut lines = vec![
        "Vault Sync Audit Log Export".to_string(),
        format!(
            "Chain version: {CURRENT_CHAIN_VERSION}; valid: {} (checked {} entries)",
            verification.valid, verification.checked_entries
        ),
        format!("Chain head: {}", verification.chain_head),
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
    let audit_key = audit_key_from_master(master_key)?;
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

fn compute_entry_hash_v1(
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

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v2(
    audit_key: &[u8; 32],
    prev_hash: &str,
    ts: i64,
    actor: &str,
    event: &str,
    object_ref: Option<&str>,
    result: &str,
    details: Option<&str>,
) -> Result<String, AuditError> {
    let canonical = serde_json::to_string(&CanonicalAuditPayloadV2 {
        chain_version: CURRENT_CHAIN_VERSION,
        ts,
        actor,
        event,
        object_ref,
        result,
        details,
    })?;
    let mut hasher = blake3::Hasher::new_keyed(audit_key);
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> Result<AuditEntry, rusqlite::Error> {
    let chain_version: i64 = row.get(7)?;
    Ok(AuditEntry {
        id: row.get(0)?,
        ts: row.get(1)?,
        actor: row.get(2)?,
        event: row.get(3)?,
        object_ref: row.get(4)?,
        result: row.get(5)?,
        details: row.get(6)?,
        chain_version: chain_version.max(0) as u32,
        prev_hash: row.get(8)?,
        entry_hash: row.get(9)?,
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
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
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
    use super::{
        append_audit_entry, compute_entry_hash_v1, export_audit_csv, export_audit_pdf,
        migrate_legacy_audit_chain, verify_audit_chain, AuditError, LEGACY_CHAIN_VERSION,
    };
    use crate::db;
    use rusqlite::params;

    const AUDIT_KEY: [u8; 32] = [0x99u8; 32];

    #[test]
    fn keyed_hash_chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("audit.db"), &[0x12u8; 32]).expect("open");

        let e1 = append_audit_entry(
            &conn,
            &AUDIT_KEY,
            100,
            "alice",
            "vault_created",
            None,
            "ok",
            None,
        )
        .expect("e1");
        let e2 = append_audit_entry(&conn, &AUDIT_KEY, 101, "alice", "unlock", None, "ok", None)
            .expect("e2");
        let e3 = append_audit_entry(
            &conn,
            &AUDIT_KEY,
            102,
            "alice",
            "file_created",
            Some("clients/deed.pdf"),
            "ok",
            None,
        )
        .expect("e3");
        assert_eq!(e1.chain_version, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        let ok = verify_audit_chain(&conn, Some(&AUDIT_KEY)).expect("verify");
        assert!(ok.valid);
        assert_eq!(ok.checked_entries, 3);
        assert_eq!(ok.chain_head, e3.entry_hash);

        // A different key cannot validate keyed entries.
        let wrong_key = verify_audit_chain(&conn, Some(&[0x11u8; 32])).expect("verify wrong key");
        assert!(!wrong_key.valid);
        assert!(matches!(
            verify_audit_chain(&conn, None),
            Err(AuditError::KeyRequired)
        ));

        let csv = export_audit_csv(&conn, Some(&AUDIT_KEY)).expect("csv");
        assert!(csv.contains("vault_created"));
        assert!(csv.contains(&e3.entry_hash));
        assert!(csv.contains("chain_head"));
        let pdf = export_audit_pdf(&conn, Some(&AUDIT_KEY)).expect("pdf");
        assert!(pdf.starts_with(b"%PDF-1.4"));

        // Tamper with middle entry
        conn.execute("UPDATE audit_log SET event = 'tampered' WHERE id = 2", [])
            .expect("tamper");
        let tampered = verify_audit_chain(&conn, Some(&AUDIT_KEY)).expect("verify tampered");
        assert!(!tampered.valid);
        assert_eq!(tampered.broken_at_id, Some(2));
        assert_eq!(tampered.chain_head, e3.entry_hash);
    }

    #[test]
    fn legacy_unkeyed_entries_migrate_to_keyed_chain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = db::open_or_create(&dir.path().join("audit.db"), &[0x12u8; 32]).expect("open");

        // Insert a legacy version 1 row using the old unkeyed hash.
        let prev = "0".repeat(64);
        let legacy_hash =
            compute_entry_hash_v1(&prev, 50, "alice", "vault_created", None, "ok", None)
                .expect("legacy hash");
        conn.execute(
            "INSERT INTO audit_log (ts, actor, event, object_ref, result, details, chain_version, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![50, "alice", "vault_created", None::<String>, "ok", None::<String>, LEGACY_CHAIN_VERSION as i64, prev, legacy_hash],
        )
        .expect("legacy row");

        // Legacy chain verifies without a key.
        let legacy_check = verify_audit_chain(&conn, None).expect("legacy verify");
        assert!(legacy_check.valid);
        assert_eq!(legacy_check.checked_entries, 1);

        // Appending a keyed entry migrates the legacy row first.
        let appended =
            append_audit_entry(&conn, &AUDIT_KEY, 51, "alice", "unlock", None, "ok", None)
                .expect("append");
        assert_eq!(appended.chain_version, 2);
        let migrated: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE chain_version = 2",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(migrated, 2);
        let checked = verify_audit_chain(&conn, Some(&AUDIT_KEY)).expect("verify migrated");
        assert!(checked.valid);
        assert_eq!(checked.checked_entries, 2);
        assert_eq!(checked.chain_head, appended.entry_hash);

        // Direct migration is idempotent.
        let again = migrate_legacy_audit_chain(&conn, &AUDIT_KEY).expect("idempotent");
        assert_eq!(again, 0);
    }
}
