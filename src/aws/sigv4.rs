use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,

    pub session_token: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key)[..]);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    outer.update(opad);
    outer.update(inner);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out[..]);
    result
}

fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn canonical_uri(url: &url::Url) -> String {
    let path = url.path();
    if path.is_empty() {
        return "/".into();
    }
    path.split('/')
        .map(|segment| uri_encode(segment, false))
        .collect::<Vec<_>>()
        .join("/")
}

fn canonical_query(url: &url::Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (uri_encode(&k, true), uri_encode(&v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_headers(headers: &[(String, String)]) -> (String, String) {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        map.entry(name.to_ascii_lowercase())
            .or_insert_with(|| value.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    let signed = map.keys().cloned().collect::<Vec<_>>().join(";");
    let block = map
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect::<String>();
    (block, signed)
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

#[allow(clippy::too_many_arguments)]
pub fn authorization(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    credentials: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> Result<String, String> {
    if amz_date.len() < 8 {
        return Err("x-amz-date must look like 20150830T123600Z".into());
    }
    let parsed = url::Url::parse(url).map_err(|e| format!("bad url: {e}"))?;
    let date = &amz_date[..8];
    let (header_block, signed_headers) = canonical_headers(headers);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri(&parsed),
        canonical_query(&parsed),
        header_block,
        signed_headers,
        payload_hash,
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(&credentials.secret_key, date, region, service);
    let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key
    ))
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(index) = headers
        .iter()
        .position(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        headers[index].1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn default_port(url: &url::Url) -> Option<u16> {
    match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sign_headers(
    method: &str,
    url: &str,
    headers: Vec<(String, String)>,
    body: &[u8],
    credentials: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> Result<Vec<(String, String)>, String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("bad url: {e}"))?;
    let host = parsed.host_str().ok_or("url has no host")?;
    let host_value = match parsed.port() {
        Some(port) if Some(port) != default_port(&parsed) => format!("{host}:{port}"),
        _ => host.to_string(),
    };
    let payload_hash = sha256_hex(body);

    let mut out: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("authorization"))
        .collect();
    set_header(&mut out, "Host", &host_value);
    set_header(&mut out, "X-Amz-Date", amz_date);
    set_header(&mut out, "X-Amz-Content-Sha256", &payload_hash);
    if let Some(token) = &credentials.session_token {
        set_header(&mut out, "X-Amz-Security-Token", token);
    }

    let mut signed: Vec<(String, String)> = Vec::new();
    for name in [
        "host",
        "content-type",
        "x-amz-content-sha256",
        "x-amz-date",
        "x-amz-security-token",
    ] {
        if let Some((_, value)) = out.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            signed.push((name.to_string(), value.clone()));
        }
    }
    let auth = authorization(
        method,
        url,
        &signed,
        &payload_hash,
        credentials,
        region,
        service,
        amz_date,
    )?;
    set_header(&mut out, "Authorization", &auth);
    Ok(out)
}

pub fn amz_date_now() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> Credentials {
        Credentials {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn the_published_aws_vector_signs_exactly() {
        let headers = vec![
            (
                "content-type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            ),
            ("host".to_string(), "iam.amazonaws.com".to_string()),
            ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        ];
        let empty_hash = sha256_hex(b"");
        let auth = authorization(
            "GET",
            "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            &headers,
            &empty_hash,
            &creds(),
            "us-east-1",
            "iam",
            "20150830T123600Z",
        )
        .unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn signing_adds_the_expected_headers() {
        let out = sign_headers(
            "GET",
            "https://abc123.execute-api.eu-west-1.amazonaws.com/prod/users?b=2&a=1",
            vec![("Accept".into(), "application/json".into())],
            b"",
            &creds(),
            "eu-west-1",
            "execute-api",
            "20240101T000000Z",
        )
        .unwrap();
        let auth = out
            .iter()
            .find(|(n, _)| n == "Authorization")
            .unwrap()
            .1
            .clone();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20240101/eu-west-1/execute-api/aws4_request"
        ));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        assert!(out
            .iter()
            .any(|(n, v)| n == "X-Amz-Date" && v == "20240101T000000Z"));
        assert!(out
            .iter()
            .any(|(n, v)| n == "Host" && v == "abc123.execute-api.eu-west-1.amazonaws.com"));
    }

    #[test]
    fn a_session_token_is_signed() {
        let mut c = creds();
        c.session_token = Some("token-value".into());
        let out = sign_headers(
            "GET",
            "https://s3.eu-west-1.amazonaws.com/bucket/key",
            vec![],
            b"",
            &c,
            "eu-west-1",
            "s3",
            "20240101T000000Z",
        )
        .unwrap();
        assert!(out
            .iter()
            .any(|(n, v)| n == "X-Amz-Security-Token" && v == "token-value"));
        let auth = out
            .iter()
            .find(|(n, _)| n == "Authorization")
            .unwrap()
            .1
            .clone();
        assert!(auth.contains("x-amz-security-token"));
    }

    #[test]
    fn signing_is_deterministic() {
        let a = sign_headers(
            "POST",
            "https://h.execute-api.us-east-1.amazonaws.com/x",
            vec![],
            b"{\"a\":1}",
            &creds(),
            "us-east-1",
            "execute-api",
            "20240101T000000Z",
        )
        .unwrap();
        let b = sign_headers(
            "POST",
            "https://h.execute-api.us-east-1.amazonaws.com/x",
            vec![],
            b"{\"a\":1}",
            &creds(),
            "us-east-1",
            "execute-api",
            "20240101T000000Z",
        )
        .unwrap();
        assert_eq!(a, b);
    }
}
