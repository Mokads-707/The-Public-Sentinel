use crate::network::models::HttpHeader;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeFingerprint {
    pub service: &'static str,

    pub signals: Vec<String>,
}

fn header<'a>(headers: &'a [HttpHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn signal(headers: &[HttpHeader], name: &str) -> Option<String> {
    header(headers, name).map(|v| format!("{name}: {v}"))
}

pub fn fingerprint(headers: &[HttpHeader]) -> Option<EdgeFingerprint> {
    let server = header(headers, "server").unwrap_or("").to_ascii_lowercase();
    let via = header(headers, "via").unwrap_or("").to_ascii_lowercase();

    let mut cloudfront = Vec::new();
    if let Some(s) = signal(headers, "x-amz-cf-id") {
        cloudfront.push(s);
    }
    if let Some(s) = signal(headers, "x-amz-cf-pop") {
        cloudfront.push(s);
    }
    if via.contains("cloudfront") {
        cloudfront.push(format!("via: {via}"));
    }
    if server.contains("cloudfront") {
        cloudfront.push(format!("server: {server}"));
    }
    if !cloudfront.is_empty() {
        return Some(EdgeFingerprint {
            service: "Amazon CloudFront",
            signals: cloudfront,
        });
    }

    if let Some(s) = signal(headers, "x-amz-apigw-id") {
        return Some(EdgeFingerprint {
            service: "Amazon API Gateway",
            signals: vec![s],
        });
    }

    if server == "amazons3"
        || (header(headers, "x-amz-request-id").is_some()
            && header(headers, "x-amz-id-2").is_some())
    {
        let mut signals = Vec::new();
        if !server.is_empty() {
            signals.push(format!("server: {server}"));
        }
        if let Some(s) = signal(headers, "x-amz-request-id") {
            signals.push(s);
        }
        if let Some(s) = signal(headers, "x-amz-id-2") {
            signals.push(s);
        }
        return Some(EdgeFingerprint {
            service: "Amazon S3",
            signals,
        });
    }

    if server.starts_with("awselb") {
        return Some(EdgeFingerprint {
            service: "AWS Elastic Load Balancer",
            signals: vec![format!("server: {server}")],
        });
    }

    if let Some(s) =
        signal(headers, "x-amzn-requestid").or_else(|| signal(headers, "x-amzn-trace-id"))
    {
        return Some(EdgeFingerprint {
            service: "AWS (API Gateway / Lambda)",
            signals: vec![s],
        });
    }

    if let Some(s) = signal(headers, "x-amz-request-id") {
        return Some(EdgeFingerprint {
            service: "AWS",
            signals: vec![s],
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> HttpHeader {
        HttpHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn cloudfront_is_recognised() {
        let fp = fingerprint(&[h("X-Amz-Cf-Id", "abc"), h("X-Amz-Cf-Pop", "FRA56-P2")]).unwrap();
        assert_eq!(fp.service, "Amazon CloudFront");
        assert_eq!(fp.signals.len(), 2);
    }

    #[test]
    fn api_gateway_is_recognised() {
        let fp = fingerprint(&[h("x-amz-apigw-id", "XYZ=")]).unwrap();
        assert_eq!(fp.service, "Amazon API Gateway");
    }

    #[test]
    fn s3_is_recognised_from_the_server_header() {
        let fp = fingerprint(&[h("Server", "AmazonS3")]).unwrap();
        assert_eq!(fp.service, "Amazon S3");
    }

    #[test]
    fn elb_is_recognised() {
        let fp = fingerprint(&[h("Server", "awselb/2.0")]).unwrap();
        assert_eq!(fp.service, "AWS Elastic Load Balancer");
    }

    #[test]
    fn a_plain_response_is_not_aws() {
        assert!(fingerprint(&[h("Server", "nginx"), h("Content-Type", "text/html")]).is_none());
        assert!(fingerprint(&[]).is_none());
    }
}
