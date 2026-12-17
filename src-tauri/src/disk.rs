//! Best-effort local disk encryption (BitLocker) detection.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskEncryptionStatus {
    Protected,
    Unprotected,
    Unknown,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskEncryptionReport {
    pub status: DiskEncryptionStatus,
    pub detail: Option<String>,
}

impl DiskEncryptionReport {
    fn unknown(detail: impl Into<String>) -> Self {
        Self {
            status: DiskEncryptionStatus::Unknown,
            detail: Some(detail.into()),
        }
    }
}

/// Maps `Win32_EncryptableVolume.ProtectionStatus` output: `0` is unprotected,
/// `1` is protected, `2` is unknown. `NONE` means the query succeeded but no
/// BitLocker-protected volume object matched the drive.
pub fn parse_bitlocker_protection(output: &str) -> DiskEncryptionStatus {
    match output.trim() {
        "1" => DiskEncryptionStatus::Protected,
        "0" | "NONE" => DiskEncryptionStatus::Unprotected,
        _ => DiskEncryptionStatus::Unknown,
    }
}

/// Extracts the drive letter from a Windows path such as `C:\Users\...`,
/// `C:/Users/...`, or `\\?\C:\Users\...`.
pub fn drive_letter_from_path(path: &str) -> Option<char> {
    let path = path.trim();
    let rest = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

pub fn check_disk_encryption(path: &Path) -> DiskEncryptionReport {
    #[cfg(target_os = "windows")]
    {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        let Some(letter) = drive_letter_from_path(&absolute.to_string_lossy()) else {
            return DiskEncryptionReport::unknown("Could not determine the volume drive letter.");
        };
        let script = format!(
            "$ErrorActionPreference='Stop'; try {{ $v = Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='{letter}'\" | Select-Object -First 1; if ($null -eq $v) {{ 'NONE' }} else {{ $v.ProtectionStatus }} }} catch {{ 'ERROR' }}"
        );
        let output = match std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            Ok(output) => output,
            Err(_) => {
                return DiskEncryptionReport::unknown("Could not determine disk encryption status.")
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let status = parse_bitlocker_protection(&stdout);
        let detail = match status {
            DiskEncryptionStatus::Protected => None,
            DiskEncryptionStatus::Unprotected => Some(
                "The local sync folder is plaintext on disk and BitLocker protection appears to be off for this volume."
                    .to_string(),
            ),
            _ => Some("Could not determine disk encryption status.".to_string()),
        };
        DiskEncryptionReport { status, detail }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        DiskEncryptionReport::unknown("Disk encryption detection is only available on Windows.")
    }
}

#[cfg(test)]
mod tests {
    use super::{drive_letter_from_path, parse_bitlocker_protection, DiskEncryptionStatus};

    #[test]
    fn parses_bitlocker_protection_statuses() {
        assert_eq!(
            parse_bitlocker_protection("1\r\n"),
            DiskEncryptionStatus::Protected
        );
        assert_eq!(
            parse_bitlocker_protection("0"),
            DiskEncryptionStatus::Unprotected
        );
        assert_eq!(
            parse_bitlocker_protection("NONE"),
            DiskEncryptionStatus::Unprotected
        );
        assert_eq!(
            parse_bitlocker_protection("2"),
            DiskEncryptionStatus::Unknown
        );
        assert_eq!(
            parse_bitlocker_protection("ERROR"),
            DiskEncryptionStatus::Unknown
        );
    }

    #[test]
    fn extracts_drive_letter_from_windows_paths() {
        assert_eq!(
            drive_letter_from_path(r"C:\Users\Murrey\Documents"),
            Some('C')
        );
        assert_eq!(drive_letter_from_path("d:/vault"), Some('D'));
        assert_eq!(drive_letter_from_path(r"\\?\E:\Vault"), Some('E'));
        assert_eq!(drive_letter_from_path(r"\\server\share"), None);
        assert_eq!(drive_letter_from_path("relative/path"), None);
    }
}
