#[allow(dead_code)]
#[derive(Debug)]
pub enum NetworkError {
    Build(String),
    Request(String),
    Timeout(String),
    Tls(String),
    Connection(String),
    TooManyRedirects(String),
    InvalidUrl(String),
    BodyRead(String),
    Other(String),
}

impl std::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Build(e) => write!(f, "Build error: {e}"),
            Self::Request(e) => write!(f, "Request error: {e}"),
            Self::Timeout(e) => write!(f, "Timeout: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            Self::Connection(e) => write!(f, "Connection error: {e}"),
            Self::TooManyRedirects(e) => write!(f, "Too many redirects: {e}"),
            Self::InvalidUrl(e) => write!(f, "Invalid URL: {e}"),
            Self::BodyRead(e) => write!(f, "Body read error: {e}"),
            Self::Other(e) => write!(f, "Network error: {e}"),
        }
    }
}

impl std::error::Error for NetworkError {}

fn with_cause(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        let part = s.to_string();
        if !out.contains(&part) {
            out.push_str(": ");
            out.push_str(&part);
        }
        src = s.source();
    }
    out
}

impl From<reqwest::Error> for NetworkError {
    fn from(e: reqwest::Error) -> Self {
        let msg = with_cause(&e);
        if e.is_timeout() {
            Self::Timeout(msg)
        } else if e.is_connect() {
            Self::Connection(msg)
        } else if e.is_builder() {
            Self::Build(msg)
        } else if e.is_request() {
            Self::Request(msg)
        } else {
            Self::Other(msg)
        }
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;

    #[tokio::test]
    async fn refused_connection_names_its_cause() {
        let err = reqwest::Client::new()
            .get("http://127.0.0.1:1/")
            .send()
            .await
            .unwrap_err();
        let msg = NetworkError::from(err).to_string();
        assert!(msg.starts_with("Connection error:"), "{msg}");
        assert!(msg.matches(": ").count() >= 2, "no cause appended: {msg}");
    }
}
