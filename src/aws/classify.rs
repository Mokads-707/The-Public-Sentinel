use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwsService {
    S3,
    ApiGateway,
    CloudFront,
    ElasticLoadBalancer,
    LambdaUrl,
    Other,
}

impl AwsService {
    pub fn label(&self) -> &'static str {
        match self {
            Self::S3 => "Amazon S3",
            Self::ApiGateway => "Amazon API Gateway",
            Self::CloudFront => "Amazon CloudFront",
            Self::ElasticLoadBalancer => "AWS Elastic Load Balancer",
            Self::LambdaUrl => "AWS Lambda function URL",
            Self::Other => "AWS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketStyle {
    VirtualHosted,

    PathStyle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsHost {
    pub service: AwsService,
    pub host: String,
    pub region: Option<String>,
    pub bucket: Option<String>,

    pub resource: Option<String>,
    pub style: Option<BucketStyle>,
}

fn looks_like_region(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() >= 3
        && parts[0].len() == 2
        && parts[0].chars().all(|c| c.is_ascii_alphabetic())
        && parts
            .last()
            .map(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
}

fn region_from(labels: &[&str]) -> Option<String> {
    labels
        .iter()
        .find(|l| looks_like_region(l))
        .map(|l| (*l).to_string())
}

fn s3_label(labels: &[&str]) -> Option<(usize, BucketStyle)> {
    for (i, label) in labels.iter().enumerate() {
        let is_service_label =
            *label == "s3" || label.starts_with("s3-") || label.starts_with("s3.");
        if !is_service_label {
            continue;
        }
        let rest = labels.get(i + 1).copied();
        let followed_by_service_part = rest
            .map(|r| r == "amazonaws" || r == "dualstack" || looks_like_region(r))
            .unwrap_or(false);
        if followed_by_service_part {
            let style = if i == 0 {
                BucketStyle::PathStyle
            } else {
                BucketStyle::VirtualHosted
            };
            return Some((i, style));
        }
    }
    None
}

fn s3_region(labels: &[&str], i: usize) -> Option<String> {
    let label = labels.get(i)?;
    if let Some(region) = label.strip_prefix("s3-website-") {
        return Some(region.to_string());
    }
    if let Some(region) = label.strip_prefix("s3-") {
        return Some(region.to_string());
    }

    labels
        .iter()
        .skip(i + 1)
        .take(2)
        .copied()
        .find(|l| *l != "dualstack" && *l != "amazonaws" && looks_like_region(l))
        .map(|l| (*l).to_string())
}

pub fn classify(input: &str) -> Option<AwsHost> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = Url::parse(&with_scheme).ok()?;
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();

    if let Some(dist) = host.strip_suffix(".cloudfront.net") {
        let resource = Some(dist.to_string());
        return Some(AwsHost {
            service: AwsService::CloudFront,
            host,
            region: None,
            bucket: None,
            resource,
            style: None,
        });
    }

    if host.ends_with(".on.aws") {
        let region = region_from(&labels);
        return Some(AwsHost {
            service: AwsService::LambdaUrl,
            host,
            region,
            bucket: None,
            resource: None,
            style: None,
        });
    }

    if host != "amazonaws.com" && !host.ends_with(".amazonaws.com") {
        return None;
    }

    if let Some(i) = labels.iter().position(|l| *l == "execute-api") {
        let region = labels
            .get(i + 1)
            .filter(|l| looks_like_region(l))
            .map(|l| (*l).to_string());
        let resource = labels[..i].join(".");
        return Some(AwsHost {
            service: AwsService::ApiGateway,
            host,
            region,
            bucket: None,
            resource: Some(resource),
            style: None,
        });
    }

    if let Some((i, style)) = s3_label(&labels) {
        let region = s3_region(&labels, i);
        let bucket = match style {
            BucketStyle::VirtualHosted => Some(labels[..i].join(".")),
            BucketStyle::PathStyle => url
                .path_segments()
                .and_then(|mut segments| segments.next())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        };
        return Some(AwsHost {
            service: AwsService::S3,
            host,
            region,
            bucket,
            resource: None,
            style: Some(style),
        });
    }

    if let Some(i) = labels.iter().position(|l| *l == "elb") {
        let region = i
            .checked_sub(1)
            .and_then(|j| labels.get(j))
            .filter(|l| looks_like_region(l))
            .map(|l| (*l).to_string());
        return Some(AwsHost {
            service: AwsService::ElasticLoadBalancer,
            host,
            region,
            bucket: None,
            resource: None,
            style: None,
        });
    }

    let region = region_from(&labels);
    Some(AwsHost {
        service: AwsService::Other,
        host,
        region,
        bucket: None,
        resource: None,
        style: None,
    })
}

pub fn bucket_root(input: &str) -> Option<String> {
    let host = classify(input)?;
    if host.service != AwsService::S3 {
        return None;
    }
    let style = host.style?;
    let with_scheme = if input.contains("://") {
        input.trim().to_string()
    } else {
        format!("https://{}", input.trim())
    };
    let mut root = Url::parse(&with_scheme).ok()?;
    root.set_query(None);
    root.set_fragment(None);
    match style {
        BucketStyle::VirtualHosted => {
            root.set_path("/");
            Some(root.to_string())
        }
        BucketStyle::PathStyle => {
            let bucket = host.bucket?;
            root.set_path(&format!("/{bucket}/"));
            Some(root.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_hosted_bucket() {
        let h = classify("https://portal-assets.s3.amazonaws.com/index.html").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.bucket.as_deref(), Some("portal-assets"));
        assert_eq!(h.style, Some(BucketStyle::VirtualHosted));
        assert_eq!(h.region, None);
    }

    #[test]
    fn regional_bucket_with_dots_in_its_name() {
        let h = classify("https://logs.prod.s3.eu-west-2.amazonaws.com/a/b").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.bucket.as_deref(), Some("logs.prod"));
        assert_eq!(h.region.as_deref(), Some("eu-west-2"));
    }

    #[test]
    fn dashed_region_form() {
        let h = classify("https://portal.s3-us-west-1.amazonaws.com/").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.bucket.as_deref(), Some("portal"));
        assert_eq!(h.region.as_deref(), Some("us-west-1"));
    }

    #[test]
    fn path_style_bucket() {
        let h = classify("https://s3.us-east-1.amazonaws.com/portal-assets/key").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.style, Some(BucketStyle::PathStyle));
        assert_eq!(h.bucket.as_deref(), Some("portal-assets"));
        assert_eq!(h.region.as_deref(), Some("us-east-1"));
    }

    #[test]
    fn a_bucket_named_like_the_service_is_still_virtual_hosted() {
        let h = classify("https://s3-logs.s3.amazonaws.com/").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.bucket.as_deref(), Some("s3-logs"));
        assert_eq!(h.style, Some(BucketStyle::VirtualHosted));
    }

    #[test]
    fn website_endpoint_carries_a_region() {
        let h = classify("https://portal.s3-website-us-east-1.amazonaws.com/").unwrap();
        assert_eq!(h.service, AwsService::S3);
        assert_eq!(h.region.as_deref(), Some("us-east-1"));
    }

    #[test]
    fn cloudfront_distribution() {
        let h = classify("https://d111111abcdef8.cloudfront.net/app.js").unwrap();
        assert_eq!(h.service, AwsService::CloudFront);
        assert_eq!(h.resource.as_deref(), Some("d111111abcdef8"));
    }

    #[test]
    fn api_gateway_stage() {
        let h =
            classify("https://abc123.execute-api.eu-central-1.amazonaws.com/prod/users").unwrap();
        assert_eq!(h.service, AwsService::ApiGateway);
        assert_eq!(h.resource.as_deref(), Some("abc123"));
        assert_eq!(h.region.as_deref(), Some("eu-central-1"));
    }

    #[test]
    fn elastic_load_balancer() {
        let h = classify("https://internal-app-123456.us-east-1.elb.amazonaws.com/").unwrap();
        assert_eq!(h.service, AwsService::ElasticLoadBalancer);
        assert_eq!(h.region.as_deref(), Some("us-east-1"));
    }

    #[test]
    fn lambda_function_url() {
        let h = classify("https://abc.lambda-url.eu-west-1.on.aws/").unwrap();
        assert_eq!(h.service, AwsService::LambdaUrl);
        assert_eq!(h.region.as_deref(), Some("eu-west-1"));
    }

    #[test]
    fn ordinary_and_lookalike_hosts_are_not_aws() {
        assert!(classify("https://portal.example.test/").is_none());
        assert!(classify("https://s3.amazonaws.com.evil.test/").is_none());
        assert!(classify("https://notamazonaws.com/").is_none());
        assert!(classify("").is_none());
    }

    #[test]
    fn bucket_root_strips_the_object_path() {
        assert_eq!(
            bucket_root("https://portal-assets.s3.amazonaws.com/css/app.css?v=2").as_deref(),
            Some("https://portal-assets.s3.amazonaws.com/")
        );
        assert_eq!(
            bucket_root("https://s3.eu-west-2.amazonaws.com/portal-assets/css/app.css").as_deref(),
            Some("https://s3.eu-west-2.amazonaws.com/portal-assets/")
        );
        assert!(bucket_root("https://portal.example.test/").is_none());
    }
}
