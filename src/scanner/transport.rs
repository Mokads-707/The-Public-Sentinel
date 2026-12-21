use uuid::Uuid;

use crate::scanner::passive::models::{ScanConfidence, ScanResult, ScanSeverity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Reached {
        status: u16,
        location: Option<String>,
    },
    Failed(String),
}

pub fn counterpart(target: &str) -> Option<String> {
    let mut u = url::Url::parse(target).ok()?;
    if u.port().is_some() {
        return None;
    }
    let next = match u.scheme() {
        "http" => "https",
        "https" => "http",
        _ => return None,
    };
    u.set_scheme(next).ok()?;
    Some(u.to_string())
}

pub fn both_urls(target: &str) -> Option<(String, String)> {
    let other = counterpart(target)?;
    if target.starts_with("https://") {
        Some((other, target.to_string()))
    } else {
        Some((target.to_string(), other))
    }
}

fn redirects_to_https(location: &str, host: &str) -> bool {
    match url::Url::parse(location) {
        Ok(u) => {
            u.scheme() == "https"
                && u.host_str()
                    .map(|h| h.eq_ignore_ascii_case(host))
                    .unwrap_or(false)
        }
        Err(_) => false,
    }
}

pub fn assess(
    http_url: &str,
    http: &Probe,
    https_url: &str,
    https: &Probe,
    tx: Uuid,
) -> Vec<ScanResult> {
    let host = url::Url::parse(http_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let mut out = Vec::new();
    let Probe::Reached { status, location } = http else {
        return out;
    };
    let upgrades = (300..400).contains(status)
        && location
            .as_deref()
            .map(|l| redirects_to_https(l, &host))
            .unwrap_or(false);
    if upgrades || !(200..300).contains(status) {
        return out;
    }
    match https {
        Probe::Reached { .. } => {
            let mut r = ScanResult::new(
                "TRANSPORT-001",
                tx,
                "Plain HTTP is served instead of redirecting to HTTPS",
                ScanSeverity::Medium,
                ScanConfidence::High,
            );
            r.description = "The site answers on both schemes, but the HTTP address returns content rather than redirecting to HTTPS. A visitor who types the address or follows an old link stays on an unencrypted connection, where traffic can be read or altered.".into();
            r.evidence = format!("GET {http_url} returned {status} with no redirect to https://{host}/. GET {https_url} was also reachable.");
            r.references = "OWASP WSTG-CRYP-03\nCWE-319: Cleartext Transmission of Sensitive Information\nMDN: https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security".into();
            out.push(r);
        }
        Probe::Failed(why) => {
            let mut r = ScanResult::new(
                "TRANSPORT-002",
                tx,
                "No HTTPS endpoint answered",
                ScanSeverity::Medium,
                ScanConfidence::Medium,
            );
            r.description = "The site answers over plain HTTP, but nothing answered over HTTPS on the default port. All traffic to it is unencrypted.".into();
            r.evidence = format!("GET {http_url} returned {status}. GET {https_url} failed: {why}");
            r.references =
                "OWASP WSTG-CRYP-01\nCWE-319: Cleartext Transmission of Sensitive Information"
                    .into();
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(status: u16) -> Probe {
        Probe::Reached {
            status,
            location: None,
        }
    }
    fn redirect(to: &str) -> Probe {
        Probe::Reached {
            status: 301,
            location: Some(to.into()),
        }
    }
    const H: &str = "http://example.com/";
    const S: &str = "https://example.com/";

    #[test]
    fn counterpart_swaps_scheme_on_default_ports() {
        assert_eq!(
            counterpart("http://example.com/a?b=1").as_deref(),
            Some("https://example.com/a?b=1")
        );
        assert_eq!(
            counterpart("https://example.com/").as_deref(),
            Some("http://example.com/")
        );
    }

    #[test]
    fn counterpart_is_not_guessed_for_explicit_ports() {
        assert_eq!(counterpart("http://127.0.0.1:8080/"), None);
        assert_eq!(counterpart("https://example.com:8443/"), None);
        assert_eq!(counterpart("ftp://example.com/"), None);
    }

    #[test]
    fn both_urls_orders_http_first() {
        assert_eq!(
            both_urls("https://example.com/x"),
            Some((
                "http://example.com/x".into(),
                "https://example.com/x".into()
            ))
        );
        assert_eq!(
            both_urls("http://example.com/x"),
            Some((
                "http://example.com/x".into(),
                "https://example.com/x".into()
            ))
        );
    }

    #[test]
    fn redirect_to_https_is_clean() {
        assert!(assess(
            H,
            &redirect("https://example.com/"),
            S,
            &ok(200),
            Uuid::nil()
        )
        .is_empty());
        assert!(assess(
            H,
            &redirect("HTTPS://EXAMPLE.com/x"),
            S,
            &ok(200),
            Uuid::nil()
        )
        .is_empty());
    }

    #[test]
    fn http_content_next_to_https_is_flagged() {
        let r = assess(H, &ok(200), S, &ok(200), Uuid::nil());
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].rule_id, "TRANSPORT-001");
    }

    #[test]
    fn redirect_to_http_or_another_host_is_not_an_upgrade() {
        assert_eq!(
            assess(
                H,
                &redirect("http://example.com/x"),
                S,
                &ok(200),
                Uuid::nil()
            )
            .len(),
            0,
            "3xx is not served content"
        );
        assert!(assess(H, &redirect("https://evil.test/"), S, &ok(200), Uuid::nil()).is_empty());
    }

    #[test]
    fn http_only_site_is_flagged_once() {
        let r = assess(
            H,
            &ok(200),
            S,
            &Probe::Failed("connection refused".into()),
            Uuid::nil(),
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].rule_id, "TRANSPORT-002");
    }

    #[test]
    fn closed_http_or_error_pages_raise_nothing() {
        assert!(assess(
            H,
            &Probe::Failed("refused".into()),
            S,
            &ok(200),
            Uuid::nil()
        )
        .is_empty());
        assert!(assess(H, &ok(404), S, &ok(200), Uuid::nil()).is_empty());
        assert!(assess(H, &ok(503), S, &Probe::Failed("x".into()), Uuid::nil()).is_empty());
    }
}
