//! Bulk import of user-selected files and folders into the local sync folder.
//!
//! Imports copy plaintext working copies into the vault workspace; the normal
//! sync engine encrypts and uploads them afterward. Paths are sanitized for
//! Windows, symlinks and hidden/system junk are skipped, and existing files are
//! never overwritten unless the caller explicitly chooses rename mode.

use crate::paths;
use crate::sync::is_ignored_filename;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::NamedTempFile;
use thiserror::Error;

const COPY_BUFFER_BYTES: usize = 128 * 1024;
const PROGRESS_BATCH_FILES: usize = 25;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("path error: {0}")]
    Path(#[from] paths::PathError),
    #[error("source path is inside the sync folder")]
    SourceInsideVault,
    #[error("sync folder path cannot be empty")]
    EmptyVaultPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    Skip,
    Rename,
}

impl ConflictPolicy {
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.unwrap_or("skip").trim().to_ascii_lowercase().as_str() {
            "" | "skip" => Ok(Self::Skip),
            "rename" => Ok(Self::Rename),
            _ => Err("Conflict policy must be 'skip' or 'rename'.".to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportProgress {
    pub total: usize,
    pub copied: usize,
    pub skipped: usize,
    pub renamed: usize,
    pub processed: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportReport {
    pub copied: usize,
    pub skipped: usize,
    pub renamed: usize,
    pub cancelled: bool,
}

struct ImportState<'a> {
    root: PathBuf,
    canonical_root: PathBuf,
    policy: ConflictPolicy,
    cancel: &'a AtomicBool,
    progress: ImportProgress,
    report: ImportReport,
    on_progress: &'a mut dyn FnMut(&ImportProgress),
}

impl ImportState<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn publish_progress(&mut self, force: bool) {
        if force || self.progress.processed.is_multiple_of(PROGRESS_BATCH_FILES) {
            (self.on_progress)(&self.progress);
        }
    }
}

pub fn import_paths(
    root: &Path,
    sources: &[PathBuf],
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(&ImportProgress),
) -> Result<ImportReport, ImportError> {
    if root.as_os_str().is_empty() {
        return Err(ImportError::EmptyVaultPath);
    }
    fs::create_dir_all(root)?;
    let canonical_root = fs::canonicalize(root)?;

    let mut total = 0usize;
    for source in sources {
        let meta = match fs::symlink_metadata(source) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            total += 1;
            continue;
        }
        if meta.is_dir() {
            ensure_not_vault(source, &canonical_root)?;
            total += count_importable_dir(source, &canonical_root)?;
        } else if meta.is_file() {
            ensure_not_vault(source, &canonical_root)?;
            total += 1;
        }
    }

    let mut state = ImportState {
        root: root.to_path_buf(),
        canonical_root,
        policy,
        cancel,
        progress: ImportProgress {
            total,
            ..Default::default()
        },
        report: ImportReport::default(),
        on_progress,
    };
    state.publish_progress(true);

    for source in sources {
        if state.cancelled() {
            state.report.cancelled = true;
            break;
        }
        let meta = match fs::symlink_metadata(source) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            state.record_skipped();
            continue;
        }
        if meta.is_file() {
            let rel = match source
                .file_name()
                .and_then(|name| name.to_str())
                .map(paths::sanitize_relative_path)
            {
                Some(Ok(rel)) => rel,
                _ => {
                    state.record_skipped();
                    continue;
                }
            };
            if should_skip_name(&rel) {
                state.record_skipped();
                continue;
            }
            state.copy_file(source, &rel)?;
        } else if meta.is_dir() {
            let root_name = match source
                .file_name()
                .and_then(|name| name.to_str())
                .map(paths::sanitize_relative_path)
            {
                Some(Ok(name)) => name,
                Some(Err(error)) => return Err(error.into()),
                None => {
                    state.record_skipped();
                    continue;
                }
            };
            state.copy_dir(source, &root_name)?;
        }
        if state.cancelled() {
            state.report.cancelled = true;
            break;
        }
    }

    state.publish_progress(true);
    Ok(state.report)
}

impl ImportState<'_> {
    fn record_skipped(&mut self) {
        self.report.skipped += 1;
        self.progress.skipped += 1;
        self.progress.processed += 1;
        self.publish_progress(false);
    }

    fn copy_dir(&mut self, source_dir: &Path, rel_prefix: &str) -> Result<(), ImportError> {
        if self.cancelled() {
            self.report.cancelled = true;
            return Ok(());
        }
        let mut entries = fs::read_dir(source_dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            if self.cancelled() {
                self.report.cancelled = true;
                return Ok(());
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                self.record_skipped();
                continue;
            };
            if should_skip_name(name) {
                self.record_skipped();
                continue;
            }
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                self.record_skipped();
                continue;
            }
            let source = entry.path();
            if is_vault_path(&source, &self.canonical_root) {
                self.record_skipped();
                continue;
            }
            let joined = format!("{rel_prefix}/{name}");
            let safe_rel = match paths::sanitize_relative_path(&joined) {
                Ok(rel) => rel,
                Err(_) => {
                    self.record_skipped();
                    continue;
                }
            };
            if file_type.is_dir() {
                self.copy_dir(&source, &safe_rel)?;
            } else if file_type.is_file() {
                self.copy_file(&source, &safe_rel)?;
            } else {
                self.record_skipped();
            }
        }
        Ok(())
    }

    fn copy_file(&mut self, source: &Path, rel_path: &str) -> Result<(), ImportError> {
        if self.cancelled() {
            self.report.cancelled = true;
            return Ok(());
        }
        let target = self.root.join(rel_path);
        let (target, renamed) = match self.choose_target(&target) {
            Some(choice) => choice,
            None => {
                self.record_skipped();
                return Ok(());
            }
        };
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut tmp = NamedTempFile::new_in(target.parent().unwrap_or(&self.root))?;
        {
            let mut input = BufReader::with_capacity(COPY_BUFFER_BYTES, File::open(source)?);
            let mut output = tmp.as_file_mut();
            io::copy(&mut input, &mut output)?;
            output.sync_all()?;
        }
        if self.cancelled() {
            drop(tmp);
            self.report.cancelled = true;
            return Ok(());
        }

        match persist_noclobber(tmp, &target) {
            Ok(()) => {
                self.report.copied += 1;
                self.progress.copied += 1;
                if renamed {
                    self.report.renamed += 1;
                    self.progress.renamed += 1;
                }
            }
            Err(NamedPersistError::Exists) => {
                // Another process created the destination between planning
                // and persist. Treat as a skip instead of overwriting.
                self.record_skipped();
                return Ok(());
            }
            Err(NamedPersistError::Io(error)) => return Err(error.into()),
        }
        self.progress.processed += 1;
        self.publish_progress(false);
        Ok(())
    }

    fn choose_target(&self, target: &Path) -> Option<(PathBuf, bool)> {
        if !target.exists() {
            return Some((target.to_path_buf(), false));
        }
        match self.policy {
            ConflictPolicy::Skip => None,
            ConflictPolicy::Rename => {
                let parent = target.parent()?;
                let name = target.file_name()?.to_str()?;
                let (stem, ext) = split_extension(name);
                for index in 2..=10_000u32 {
                    let candidate = if ext.is_empty() {
                        parent.join(format!("{stem} ({index})"))
                    } else {
                        parent.join(format!("{stem} ({index}).{ext}"))
                    };
                    if !candidate.exists() {
                        return Some((candidate, true));
                    }
                }
                None
            }
        }
    }
}

enum NamedPersistError {
    Exists,
    Io(io::Error),
}

fn persist_noclobber(tmp: NamedTempFile, target: &Path) -> Result<(), NamedPersistError> {
    match tmp.persist_noclobber(target) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            Err(NamedPersistError::Exists)
        }
        Err(error) => Err(NamedPersistError::Io(error.error)),
    }
}

fn split_extension(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

fn should_skip_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.starts_with('.')
        || is_ignored_filename(name)
        || matches!(
            lower.as_str(),
            "$recycle.bin" | "system volume information" | "lost+found"
        )
}

fn is_vault_path(path: &Path, canonical_root: &Path) -> bool {
    if path == canonical_root || path.starts_with(canonical_root) {
        return true;
    }
    fs::canonicalize(path)
        .map(|canonical| canonical == canonical_root || canonical.starts_with(canonical_root))
        .unwrap_or(false)
}

fn ensure_not_vault(source: &Path, canonical_root: &Path) -> Result<(), ImportError> {
    if is_vault_path(source, canonical_root) {
        return Err(ImportError::SourceInsideVault);
    }
    Ok(())
}

fn count_importable_dir(dir: &Path, canonical_root: &Path) -> Result<usize, ImportError> {
    let mut count = 0usize;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            count += 1;
            continue;
        };
        // Skipped entries (hidden junk, symlinks, vault-internal paths, and
        // unsupported file types) each publish one skipped progress tick.
        // Normal directories do not tick on their own; their files do.
        if should_skip_name(name) {
            count += 1;
            continue;
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            count += 1;
            continue;
        }
        let path = entry.path();
        if is_vault_path(&path, canonical_root) {
            count += 1;
            continue;
        }
        if paths::sanitize_relative_path(name).is_err() {
            count += 1;
            continue;
        }
        if file_type.is_dir() {
            count += count_importable_dir(&path, canonical_root)?;
        } else {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::{import_paths, ConflictPolicy, ImportError, ImportProgress};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn imports_nested_folder_and_skips_junk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("VaultSync");
        let source = dir.path().join("Matter A");
        std::fs::create_dir_all(source.join("sub")).expect("mkdir");
        std::fs::write(source.join("brief.txt"), b"brief").expect("write");
        std::fs::write(source.join("sub/notes.tmp"), b"temp").expect("write");
        std::fs::write(source.join(".hidden"), b"hidden").expect("write");
        std::fs::write(source.join("Thumbs.db"), b"junk").expect("write");
        std::fs::write(source.join("sub/evidence.txt"), b"evidence").expect("write");

        let cancel = AtomicBool::new(false);
        let mut progress = Vec::new();
        let mut on_progress = |item: &ImportProgress| progress.push(item.clone());
        let report = import_paths(
            &vault,
            &[source],
            ConflictPolicy::Skip,
            &cancel,
            &mut on_progress,
        )
        .expect("import");

        assert_eq!(report.copied, 2);
        assert_eq!(report.skipped, 3);
        assert!(!report.cancelled);
        assert_eq!(
            std::fs::read(vault.join("Matter A/brief.txt")).expect("brief"),
            b"brief"
        );
        assert_eq!(
            std::fs::read(vault.join("Matter A/sub/evidence.txt")).expect("evidence"),
            b"evidence"
        );
        assert!(!vault.join("Matter A/.hidden").exists());
        assert!(!vault.join("Matter A/sub/notes.tmp").exists());
        assert!(!vault.join("Matter A/Thumbs.db").exists());
        assert_eq!(
            progress.last().map(|p| (p.processed, p.total)),
            Some((5, 5))
        );
    }

    #[test]
    fn skip_and_rename_collision_policies_never_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("VaultSync");
        std::fs::create_dir_all(&vault).expect("mkdir");
        std::fs::write(vault.join("report.txt"), b"original").expect("write vault");
        let incoming_dir = dir.path().join("Matter C");
        std::fs::create_dir_all(&incoming_dir).expect("mkdir");
        std::fs::write(incoming_dir.join("report.txt"), b"incoming").expect("write incoming");
        std::fs::create_dir_all(vault.join("Matter C")).expect("mkdir vault nested");
        std::fs::write(vault.join("Matter C/report.txt"), b"existing nested")
            .expect("write vault nested");
        let cancel = AtomicBool::new(false);
        let mut noop = |_progress: &ImportProgress| {};

        // Skip mode keeps the existing destination untouched and never writes
        // the skipped source under a different name.
        let report = import_paths(
            &vault,
            &[incoming_dir.join("report.txt"), incoming_dir.clone()],
            ConflictPolicy::Skip,
            &cancel,
            &mut noop,
        )
        .expect("skip import");
        assert_eq!(report.copied, 0);
        assert_eq!(report.skipped, 2);
        assert_eq!(
            std::fs::read(vault.join("report.txt")).expect("original"),
            b"original"
        );
        assert_eq!(
            std::fs::read(vault.join("Matter C/report.txt")).expect("existing nested"),
            b"existing nested"
        );

        // Rename mode keeps both the original and the incoming copies.
        let report = import_paths(
            &vault,
            &[incoming_dir.join("report.txt"), incoming_dir.clone()],
            ConflictPolicy::Rename,
            &cancel,
            &mut noop,
        )
        .expect("rename import");
        assert_eq!(report.copied, 2);
        assert_eq!(report.renamed, 2);
        assert_eq!(
            std::fs::read(vault.join("report (2).txt")).expect("renamed"),
            b"incoming"
        );
        assert_eq!(
            std::fs::read(vault.join("Matter C/report (2).txt")).expect("renamed nested"),
            b"incoming"
        );
        assert_eq!(
            std::fs::read(vault.join("report.txt")).expect("original"),
            b"original"
        );
    }

    #[test]
    fn rejects_source_inside_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("VaultSync");
        let nested = vault.join("nested");
        std::fs::create_dir_all(&nested).expect("mkdir");
        let cancel = AtomicBool::new(false);
        let mut noop = |_progress: &ImportProgress| {};
        let result = import_paths(&vault, &[nested], ConflictPolicy::Skip, &cancel, &mut noop);
        assert!(matches!(result, Err(ImportError::SourceInsideVault)));
    }

    // Windows forbids creating source names containing `<`, `>`, or `?`;
    // path-sanitization behavior itself is covered by the `paths` tests.
    #[cfg(not(windows))]
    #[test]
    fn sanitizes_top_level_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("VaultSync");
        let source = dir.path().join("<bad>?.txt");
        std::fs::write(&source, b"clean-me").expect("write");
        let cancel = AtomicBool::new(false);
        let mut noop = |_progress: &ImportProgress| {};
        let report = import_paths(&vault, &[source], ConflictPolicy::Skip, &cancel, &mut noop)
            .expect("import");
        assert_eq!(report.copied, 1);
        assert_eq!(
            std::fs::read(vault.join("bad.txt")).expect("sanitized"),
            b"clean-me"
        );
    }

    #[test]
    fn cancellation_stops_before_copying_more_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("VaultSync");
        let source = dir.path().join("Source");
        std::fs::create_dir_all(&source).expect("mkdir");
        std::fs::write(source.join("a.txt"), b"a").expect("write");
        std::fs::write(source.join("b.txt"), b"b").expect("write");
        let cancel = AtomicBool::new(true);
        let mut noop = |_progress: &ImportProgress| {};
        let report = import_paths(&vault, &[source], ConflictPolicy::Skip, &cancel, &mut noop)
            .expect("cancelled import");
        assert!(report.cancelled);
        assert_eq!(report.copied, 0);
    }
}
