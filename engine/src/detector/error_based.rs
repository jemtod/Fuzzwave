use super::Detection;
use crate::types::Severity;

const ERROR_PATTERNS: &[&str] = &[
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
    // Template engines
    "jinja2.exceptions",
    "jinja template error",
    "twig\\error\\syntaxerror",
    "freemarker template error",
    "velocityexception",
    "erb::syntaxerror",
    "liquid syntax error",
];

/// Cari pesan error database atau template engine yang umum.
pub fn detect(response_body: &str) -> Option<Detection> {
    let normalized_body = response_body.to_ascii_lowercase();
    ERROR_PATTERNS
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
        let result = detect("You Have an Error in your SQL Syntax near 'marker'");

        assert!(result.is_some());
    }

    #[test]
    fn detects_template_engine_error_message() {
        let result = detect("jinja2.exceptions.TemplateSyntaxError: unexpected end");

        assert_eq!(result.unwrap().severity, Severity::Medium);
    }

    #[test]
    fn ignores_normal_response() {
        let result = detect("Search results for fuzz-marker");

        assert!(result.is_none());
    }
}
