use percent_encoding::percent_decode_str;

use super::Detection;
use crate::types::Severity;

/// Cari payload yang dipantulkan utuh atau dipantulkan setelah percent-decode.
/// HTML entity yang sudah di-escape tidak dianggap sebagai refleksi positif.
pub fn detect(payload: &str, response_body: &str) -> Option<Detection> {
    let decoded_payload = percent_decode_str(payload).decode_utf8_lossy();
    let candidates = [payload, decoded_payload.as_ref()];

    candidates
        .iter()
        .find(|candidate| !candidate.is_empty() && response_body.contains(**candidate))
        .map(|candidate| {
            Detection::new(
                format!("payload tercermin utuh di response: {candidate}"),
                Severity::Medium,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_payload_reflected_verbatim() {
        let result = detect("<fuzz-marker>", "<html><fuzz-marker></html>");

        assert_eq!(result.unwrap().severity, Severity::Medium);
    }

    #[test]
    fn detects_payload_after_percent_decoding() {
        let result = detect("%3Cfuzz-marker%3E", "<html><fuzz-marker></html>");

        assert!(result.is_some());
    }

    #[test]
    fn ignores_html_escaped_payload() {
        let result = detect("<fuzz-marker>", "&lt;fuzz-marker&gt;");

        assert!(result.is_none());
    }
}
