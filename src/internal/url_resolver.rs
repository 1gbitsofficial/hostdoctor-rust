/// Resolves a redirect `Location` value against the URL it came from.
/// Returns `None` when the reference cannot be resolved.
///
/// Deliberately hand-rolled (instead of `Url::join`) so the output matches
/// the other HostDoctor SDKs byte for byte - redirect chains are part of
/// the report.
pub fn resolve(base: &str, reference: &str) -> Option<String> {
    let reference = reference.trim();
    if reference.is_empty() {
        return None;
    }

    if has_scheme(reference) {
        return Some(reference.to_string());
    }

    let (scheme, rest) = base.split_once("://")?;
    let (authority, base_path) = match rest.find(['/', '?', '#']) {
        Some(pos) if rest.as_bytes()[pos] == b'/' => {
            let (auth, path) = rest.split_at(pos);
            let path = path.split(['?', '#']).next().unwrap_or("/");
            (auth, path.to_string())
        }
        Some(pos) => (&rest[..pos], "/".to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let origin = format!("{scheme}://{authority}");

    if let Some(rest) = reference.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }

    if reference.starts_with('/') {
        return Some(format!("{origin}{}", remove_dot_segments(reference)));
    }

    if reference.starts_with('?') {
        return Some(format!("{origin}{base_path}{reference}"));
    }

    if reference.starts_with('#') {
        return None;
    }

    let directory = match base_path.rfind('/') {
        Some(pos) => &base_path[..=pos],
        None => "/",
    };
    Some(format!(
        "{origin}{}",
        remove_dot_segments(&format!("{directory}{reference}"))
    ))
}

fn has_scheme(reference: &str) -> bool {
    let Some(pos) = reference.find("://") else {
        return false;
    };
    let prefix = &reference[..pos];
    let mut chars = prefix.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

fn remove_dot_segments(path: &str) -> String {
    let (path, query) = match path.find('?') {
        Some(pos) => (&path[..pos], &path[pos..]),
        None => (path, ""),
    };

    let mut output: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "." | "" => continue,
            ".." => {
                output.pop();
            }
            other => output.push(other),
        }
    }

    let mut normalized = format!("/{}", output.join("/"));
    if path.ends_with('/') && normalized != "/" {
        normalized.push('/');
    }
    normalized.push_str(query);
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_redirect_locations() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            (
                "https://a.example/x",
                "https://b.example/y",
                Some("https://b.example/y"),
            ),
            (
                "https://a.example/x",
                "//b.example/y",
                Some("https://b.example/y"),
            ),
            ("https://a.example/x/y", "/z", Some("https://a.example/z")),
            (
                "https://a.example/dir/page",
                "other",
                Some("https://a.example/dir/other"),
            ),
            ("https://a.example/", "page", Some("https://a.example/page")),
            (
                "https://a.example/a/b/c",
                "../d",
                Some("https://a.example/a/d"),
            ),
            (
                "https://a.example/a/b",
                "./c",
                Some("https://a.example/a/c"),
            ),
            (
                "https://a.example/page",
                "?x=1",
                Some("https://a.example/page?x=1"),
            ),
            (
                "https://a.example:8443/x",
                "/y",
                Some("https://a.example:8443/y"),
            ),
            (
                "https://a.example/dir/",
                "p?x=2",
                Some("https://a.example/dir/p?x=2"),
            ),
            ("https://a.example/x", "#top", None),
            ("https://a.example/x", "", None),
            ("https://a.example/a/", "b/", Some("https://a.example/a/b/")),
        ];
        for (base, reference, expected) in cases {
            assert_eq!(
                resolve(base, reference).as_deref(),
                *expected,
                "base={base} ref={reference}"
            );
        }
    }
}
