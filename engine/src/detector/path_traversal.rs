use super::Detection;
use crate::types::Severity;

const FILE_CONTENT_PATTERNS: &[&str] = &[
    "root:x:0:0:",
    "root:*:0:0:",
    "daemon:x:1:1:",
    "[boot loader]",
    "for 16-bit app support",
    "c:\\windows\\system32",
];

/// Cari penanda isi file sistem yang lazim pada response path traversal.
pub fn detect(response_body: &str) -> Option<Detection> {
    let normalized_body = response_body.to_ascii_lowercase();
    FILE_CONTENT_PATTERNS
        .iter()
        .find(|pattern| normalized_body.contains(**pattern))
        .map(|pattern| {
            Detection::new(
                format!("response memuat penanda file sistem: {pattern}"),
                Severity::High,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unix_passwd_content() {
        let result = detect("root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:");

        assert_eq!(result.unwrap().severity, Severity::High);
    }

    #[test]
    fn detects_windows_system_file_marker() {
        let result = detect("[boot loader]\ntimeout=30");

        assert!(result.is_some());
    }

    #[test]
    fn ignores_normal_application_response() {
        let result = detect("Welcome to the local fuzzing lab");

        assert!(result.is_none());
    }
}
