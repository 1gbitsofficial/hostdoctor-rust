use serde_json::{Map, Value};

/// Ensures secrets never leak into reports or logs. Reports may travel far
/// (support tickets, CI logs), so redaction happens at the source.
pub const PLACEHOLDER: &str = "[REDACTED]";

const SENSITIVE: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "api-key",
];

pub fn is_sensitive(name: &str) -> bool {
    SENSITIVE.contains(&name.to_ascii_lowercase().as_str())
}

/// Redacts sensitive values in a header map whose values are strings or
/// arrays of strings (the report representation).
pub fn headers(headers: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (name, value) in headers {
        if is_sensitive(name) {
            let redacted = match value {
                Value::Array(values) => {
                    Value::Array(values.iter().map(|_| Value::from(PLACEHOLDER)).collect())
                }
                _ => Value::from(PLACEHOLDER),
            };
            out.insert(name.clone(), redacted);
        } else {
            out.insert(name.clone(), value.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_sensitive_headers_case_insensitively() {
        let mut input = Map::new();
        input.insert("Authorization".into(), json!("Bearer secret"));
        input.insert("content-type".into(), json!("text/html"));
        input.insert("set-cookie".into(), json!(["a=1", "b=2"]));

        let out = headers(&input);
        assert_eq!(out["Authorization"], json!(PLACEHOLDER));
        assert_eq!(out["content-type"], json!("text/html"));
        assert_eq!(out["set-cookie"], json!([PLACEHOLDER, PLACEHOLDER]));
    }

    #[test]
    fn sensitivity_check() {
        assert!(is_sensitive("authorization"));
        assert!(is_sensitive("X-API-KEY"));
        assert!(!is_sensitive("server"));
    }
}
