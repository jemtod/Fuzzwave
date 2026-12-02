use super::Detection;
use crate::types::Severity;

const DATABASE_ERROR_PATTERNS: &[&str] = &[
    // MySQL / MariaDB
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysqli_sql_exception",
    // PostgreSQL
    "pg_query(): query failed",
    "postgresql query failed",
    "syntax error at or near",
    // Microsoft SQL Server
    "unclosed quotation mark after the character string",
    "microsoft sql server",
    "[sql server]",
    // SQLite
    "sqlite error",
    "sqlite3.operationalerror",
];

const TEMPLATE_ERROR_PATTERNS: &[&str] = &[
    // Jinja
    "jinja2.exceptions",
    "jinja template error",
    // Twig
    "twig\\error\\syntaxerror",
    // FreeMarker
    "freemarker template error",
    // Velocity
    "velocityexception",
    // ERB
    "erb::syntaxerror",
    // Liquid
    "liquid syntax error",
];

/// Cari pesan error database yang umum.
pub fn detect_database_error(response_body: &str) -> Option<Detection> {
    detect_matching_pattern(response_body, DATABASE_ERROR_PATTERNS)
}

/// Cari pesan error template engine yang umum.
pub fn detect_template_error(response_body: &str) -> Option<Detection> {
    detect_matching_pattern(response_body, TEMPLATE_ERROR_PATTERNS)
}

fn detect_matching_pattern(response_body: &str, patterns: &[&str]) -> Option<Detection> {
    let normalized_body = response_body.to_ascii_lowercase();
    patterns
        .iter()
        .find(|pattern| normalized_body.contains(**pattern))
        .map(|pattern| {
            Detection::new(
                format!("response memuat pola error: {pattern}"),
                Severity::Medium,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_mysql_error_message_case_insensitively() {
        let result = detect_database_error("You Have an Error in your SQL Syntax near 'marker'");

        assert!(result.is_some());
    }

    #[test]
    fn detects_template_engine_error_message() {
        let result = detect_template_error("jinja2.exceptions.TemplateSyntaxError: unexpected end");

        assert_eq!(result.unwrap().severity, Severity::Medium);
    }

    #[test]
    fn ignores_normal_response() {
        let result = detect_database_error("Search results for fuzz-marker");

        assert!(result.is_none());
    }

    #[test]
    fn database_detector_ignores_template_errors() {
        assert!(detect_database_error("jinja2.exceptions.TemplateSyntaxError").is_none());
    }

    #[test]
    fn template_detector_ignores_database_errors() {
        assert!(detect_template_error("You have an error in your SQL syntax").is_none());
    }
}
