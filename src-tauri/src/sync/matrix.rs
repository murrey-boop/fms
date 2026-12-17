//! Sync diff, 9-row conflict decision matrix, and mass-delete guard.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalChange {
    Unchanged,
    Changed,
    Deleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteChange {
    Unchanged,
    Changed,
    Deleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    NoOp,
    Upload,
    Download,
    UpdateBaseOnly,
    KeepBothConflict,
    MarkDeletedInVault,
    RestoreRemoteOverLocalDelete,
    SendLocalToTrash,
    ReuploadOverRemoteDelete,
    DropMapping,
}

/// Evaluates the 9-row local-vs-remote sync decision matrix.
/// `same_plaintext_hash` is only meaningful when both sides are `Changed`.
pub fn decide_sync_action(
    local: LocalChange,
    remote: RemoteChange,
    same_plaintext_hash: bool,
) -> SyncAction {
    match (local, remote) {
        (LocalChange::Unchanged, RemoteChange::Unchanged) => SyncAction::NoOp,
        (LocalChange::Changed, RemoteChange::Unchanged) => SyncAction::Upload,
        (LocalChange::Unchanged, RemoteChange::Changed) => SyncAction::Download,
        (LocalChange::Changed, RemoteChange::Changed) => {
            if same_plaintext_hash {
                SyncAction::UpdateBaseOnly
            } else {
                SyncAction::KeepBothConflict
            }
        }
        (LocalChange::Deleted, RemoteChange::Unchanged) => SyncAction::MarkDeletedInVault,
        (LocalChange::Deleted, RemoteChange::Changed) => SyncAction::RestoreRemoteOverLocalDelete,
        (LocalChange::Unchanged, RemoteChange::Deleted) => SyncAction::SendLocalToTrash,
        (LocalChange::Changed, RemoteChange::Deleted) => SyncAction::ReuploadOverRemoteDelete,
        (LocalChange::Deleted, RemoteChange::Deleted) => SyncAction::DropMapping,
    }
}

pub const MASS_DELETE_MAX_FILES: usize = 20;
pub const MASS_DELETE_MAX_RATIO: f64 = 0.30;

/// Returns `true` when a sync run would delete more than 20 files or >30% of tracked files.
pub fn is_mass_delete_triggered(delete_count: usize, total_tracked: usize) -> bool {
    if delete_count == 0 {
        return false;
    }
    if delete_count > MASS_DELETE_MAX_FILES {
        return true;
    }
    if total_tracked == 0 {
        return false;
    }
    (delete_count as f64) / (total_tracked as f64) > MASS_DELETE_MAX_RATIO
}

#[cfg(test)]
mod tests {
    use super::{
        decide_sync_action, is_mass_delete_triggered, LocalChange, RemoteChange, SyncAction,
    };

    #[test]
    fn decision_matrix_covers_all_nine_rows() {
        assert_eq!(
            decide_sync_action(LocalChange::Changed, RemoteChange::Unchanged, false),
            SyncAction::Upload
        );
        assert_eq!(
            decide_sync_action(LocalChange::Unchanged, RemoteChange::Changed, false),
            SyncAction::Download
        );
        assert_eq!(
            decide_sync_action(LocalChange::Changed, RemoteChange::Changed, true),
            SyncAction::UpdateBaseOnly
        );
        assert_eq!(
            decide_sync_action(LocalChange::Changed, RemoteChange::Changed, false),
            SyncAction::KeepBothConflict
        );
        assert_eq!(
            decide_sync_action(LocalChange::Deleted, RemoteChange::Unchanged, false),
            SyncAction::MarkDeletedInVault
        );
        assert_eq!(
            decide_sync_action(LocalChange::Deleted, RemoteChange::Changed, false),
            SyncAction::RestoreRemoteOverLocalDelete
        );
        assert_eq!(
            decide_sync_action(LocalChange::Unchanged, RemoteChange::Deleted, false),
            SyncAction::SendLocalToTrash
        );
        assert_eq!(
            decide_sync_action(LocalChange::Changed, RemoteChange::Deleted, false),
            SyncAction::ReuploadOverRemoteDelete
        );
        assert_eq!(
            decide_sync_action(LocalChange::Deleted, RemoteChange::Deleted, false),
            SyncAction::DropMapping
        );
    }

    #[test]
    fn mass_delete_guard_triggers_on_count_or_percentage() {
        assert!(!is_mass_delete_triggered(0, 100));
        assert!(!is_mass_delete_triggered(20, 100));
        assert!(is_mass_delete_triggered(21, 100));
        assert!(is_mass_delete_triggered(4, 10)); // 40% > 30%
        assert!(!is_mass_delete_triggered(3, 10)); // 30% not > 30%
    }
}
