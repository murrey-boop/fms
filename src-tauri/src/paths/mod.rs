//! Windows path sanitization and normalization module.

use thiserror::Error;

const RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    EmptyPath,
    #[error("path contains unsafe segment")]
    UnsafeSegment,
}

pub fn sanitize_relative_path(input: &str) -> Result<String, PathError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PathError::EmptyPath);
    }

    let segments = trimmed
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .map(sanitize_segment)
        .collect::<Result<Vec<_>, _>>()?;

    if segments.is_empty() {
        return Err(PathError::EmptyPath);
    }

    Ok(segments.join("/"))
}

fn sanitize_segment(segment: &str) -> Result<String, PathError> {
    let candidate = segment.trim();
    if candidate == "." || candidate == ".." {
        return Err(PathError::UnsafeSegment);
    }

    let stripped = candidate
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        .filter(|c| !c.is_control())
        .collect::<String>();

    let stripped = stripped.trim_end_matches(['.', ' ']).trim().to_string();
    if stripped.is_empty() {
        return Err(PathError::UnsafeSegment);
    }

    let reserved_safe = reserve_name_guard(&stripped);
    Ok(reserved_safe)
}

fn reserve_name_guard(segment: &str) -> String {
    match segment.split_once('.') {
        Some((stem, rest)) => {
            if RESERVED_NAMES.contains(&stem.to_uppercase().as_str()) {
                format!("{stem}_safe.{rest}")
            } else {
                segment.to_string()
            }
        }
        None => {
            if RESERVED_NAMES.contains(&segment.to_uppercase().as_str()) {
                format!("{segment}_safe")
            } else {
                segment.to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{sanitize_relative_path, PathError};

    #[test]
    fn strips_forbidden_windows_characters() {
        let out = sanitize_relative_path("Clients/<Acme>|Case?.pdf");
        assert_eq!(out.as_deref(), Ok("Clients/AcmeCase.pdf"));
    }

    #[test]
    fn trims_trailing_dots_and_spaces() {
        let out = sanitize_relative_path("Records/statement .");
        assert_eq!(out.as_deref(), Ok("Records/statement"));
    }

    #[test]
    fn rejects_dot_dot_segment() {
        let out = sanitize_relative_path("../secret.txt");
        assert_eq!(out, Err(PathError::UnsafeSegment));
    }

    #[test]
    fn guards_reserved_name_preserving_extension() {
        assert_eq!(
            sanitize_relative_path("matters/CON.txt").as_deref(),
            Ok("matters/CON_safe.txt")
        );
        assert_eq!(
            sanitize_relative_path("matters/NUL").as_deref(),
            Ok("matters/NUL_safe")
        );
        assert_eq!(
            sanitize_relative_path("matters/lpt1.tar.gz").as_deref(),
            Ok("matters/lpt1_safe.tar.gz")
        );
    }
}
