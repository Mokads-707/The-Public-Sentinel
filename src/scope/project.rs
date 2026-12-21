pub fn host_of(target: &str) -> Option<String> {
    let t = target.trim();
    if t.is_empty() {
        return None;
    }
    let with_scheme = if t.contains("://") {
        t.to_string()
    } else {
        format!("https://{t}")
    };
    url::Url::parse(&with_scheme)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        })
        .filter(|h| !h.is_empty())
}

pub fn host_in_scope(host: &str, scope_host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let s = scope_host.trim_end_matches('.').to_ascii_lowercase();
    !s.is_empty() && (h == s || h.ends_with(&format!(".{s}")))
}

pub fn url_in_scope(url: &str, project_target: &str) -> bool {
    let Some(scope) = host_of(project_target) else {
        return false;
    };
    match url::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u
            .host_str()
            .map(|h| host_in_scope(h, &scope))
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_host_and_subdomains_are_in_scope() {
        assert!(url_in_scope(
            "https://portal.example.test/a?b=1",
            "portal.example.test"
        ));
        assert!(url_in_scope(
            "http://api.portal.example.test/",
            "https://portal.example.test"
        ));
        assert!(url_in_scope(
            "https://PORTAL.example.test./",
            "portal.example.test"
        ));
    }

    #[test]
    fn lookalikes_and_other_hosts_are_out_of_scope() {
        assert!(!url_in_scope(
            "https://xportal.example.test/",
            "portal.example.test"
        ));
        assert!(!url_in_scope(
            "https://portal.example.test.evil.test/",
            "portal.example.test"
        ));
        assert!(!url_in_scope(
            "https://example.test/",
            "portal.example.test"
        ));
        assert!(!url_in_scope("file:///etc/hosts", "portal.example.test"));
        assert!(!url_in_scope("https://portal.example.test/", ""));
    }
}
