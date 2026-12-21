use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Application,
    Infrastructure,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TechEvidence {
    pub name: String,
    pub layer: Layer,
    pub confidence: f64,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointCategory {
    Auth,
    Api,
    Upload,
    Admin,
    Search,
    Static,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointClass {
    pub url: String,
    pub category: EndpointCategory,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplicationProfile {
    pub technologies: Vec<TechEvidence>,
    pub infrastructure: Vec<TechEvidence>,
    pub endpoints: Vec<EndpointClass>,
}

#[derive(Debug, Clone)]
pub struct Observation {
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub fn profile(observations: &[Observation]) -> ApplicationProfile {
    let mut profile = ApplicationProfile::default();
    for o in observations {
        fingerprint_headers(o, &mut profile);
        fingerprint_cookies(o, &mut profile);
        fingerprint_body(o, &mut profile);
        profile.endpoints.push(classify_endpoint(o));
    }
    profile
}

fn merge(profile: &mut ApplicationProfile, name: &str, layer: Layer, weight: f64, source: String) {
    let list = match layer {
        Layer::Application => &mut profile.technologies,
        Layer::Infrastructure => &mut profile.infrastructure,
    };
    if let Some(existing) = list.iter_mut().find(|t| t.name.eq_ignore_ascii_case(name)) {
        existing.confidence = (1.0 - (1.0 - existing.confidence) * (1.0 - weight)).min(1.0);
        if !existing.sources.contains(&source) {
            existing.sources.push(source);
        }
    } else {
        list.push(TechEvidence {
            name: name.to_string(),
            layer,
            confidence: weight,
            sources: vec![source],
        });
    }
}

fn header(o: &Observation, name: &str) -> Option<String> {
    o.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn fingerprint_headers(o: &Observation, profile: &mut ApplicationProfile) {
    let src = format!("header on {}", o.url);
    if let Some(v) = header(o, "x-powered-by") {
        let low = v.to_ascii_lowercase();
        if low.contains("php") {
            merge(profile, "PHP", Layer::Application, 0.8, src.clone());
        }
        if low.contains("express") {
            merge(profile, "Express", Layer::Application, 0.85, src.clone());
        }
        if low.contains("asp.net") {
            merge(profile, "ASP.NET", Layer::Application, 0.85, src.clone());
        }
    }
    if let Some(v) = header(o, "server") {
        let low = v.to_ascii_lowercase();
        for (needle, name, layer, weight) in [
            ("nginx", "nginx", Layer::Infrastructure, 0.9),
            ("apache", "Apache", Layer::Infrastructure, 0.85),
            ("cloudfront", "CloudFront", Layer::Infrastructure, 0.95),
            ("amazons3", "Amazon S3", Layer::Infrastructure, 0.95),
            ("gunicorn", "gunicorn", Layer::Infrastructure, 0.8),
            ("uvicorn", "uvicorn", Layer::Infrastructure, 0.8),
        ] {
            if low.contains(needle) {
                merge(profile, name, layer, weight, src.clone());
            }
        }
    }
    if header(o, "x-drupal-cache").is_some() {
        merge(profile, "Drupal", Layer::Application, 0.9, src.clone());
    }
    if header(o, "x-generator").is_some() {
        merge(profile, "SSG", Layer::Application, 0.6, src);
    }
}

fn fingerprint_cookies(o: &Observation, profile: &mut ApplicationProfile) {
    let set_cookie = header(o, "set-cookie")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let src = format!("cookie on {}", o.url);
    let rules: &[(&str, &str, f64)] = &[
        ("phpsessid", "PHP", 0.85),
        ("laravel_session", "Laravel", 0.95),
        ("csrftoken", "Django", 0.8),
        ("sessionid=", "Django", 0.7),
        ("jsessionid", "Java/Spring", 0.9),
        ("asp.net_sessionid", "ASP.NET", 0.95),
        ("connect.sid", "Express", 0.9),
        ("rails_session", "Rails", 0.95),
    ];
    for (needle, name, weight) in rules {
        if set_cookie.contains(needle) {
            merge(profile, name, Layer::Application, *weight, src.clone());
        }
    }
    if set_cookie.contains("__cf") {
        merge(profile, "Cloudflare", Layer::Infrastructure, 0.9, src);
    }
}

fn fingerprint_body(o: &Observation, profile: &mut ApplicationProfile) {
    let low = o.body.to_ascii_lowercase();
    let src = format!("body of {}", o.url);
    let rules: &[(&str, &str, f64)] = &[
        ("wp-content", "WordPress", 0.95),
        ("wp-json", "WordPress", 0.9),
        ("__next_data__", "Next.js", 0.95),
        ("__nuxt__", "Nuxt", 0.95),
        ("data-reactroot", "React", 0.8),
        ("ng-version", "Angular", 0.9),
        ("data-v-app", "Vue", 0.85),
        ("/ vite /", "Vite", 0.7),
        ("_gfForm", "Gravity Forms", 0.7),
    ];
    for (needle, name, weight) in rules {
        if low.contains(needle) {
            merge(profile, name, Layer::Application, *weight, src.clone());
        }
    }
    if low.contains("\"data\"") && low.contains("\"errors\"") && o.url.contains("graphql") {
        merge(profile, "GraphQL", Layer::Application, 0.9, src.clone());
    }
    if crate::aws::classify(&o.url).is_some() {
        merge(profile, "AWS", Layer::Infrastructure, 0.9, src.clone());
    }
    if o.url.contains("cloudfront.net") {
        merge(profile, "CloudFront", Layer::Infrastructure, 0.9, src);
    }
}

pub fn classify_endpoint(o: &Observation) -> EndpointClass {
    let url = o.url.to_ascii_lowercase();
    let mut reasons = Vec::new();
    let mut category = EndpointCategory::Unknown;

    let rules: &[(&str, EndpointCategory)] = &[
        ("login", EndpointCategory::Auth),
        ("signin", EndpointCategory::Auth),
        ("sign-in", EndpointCategory::Auth),
        ("auth", EndpointCategory::Auth),
        ("session", EndpointCategory::Auth),
        ("register", EndpointCategory::Auth),
        ("signup", EndpointCategory::Auth),
        ("password", EndpointCategory::Auth),
        ("logout", EndpointCategory::Auth),
        ("upload", EndpointCategory::Upload),
        ("attachment", EndpointCategory::Upload),
        ("admin", EndpointCategory::Admin),
        ("dashboard", EndpointCategory::Admin),
        ("wp-admin", EndpointCategory::Admin),
        ("search", EndpointCategory::Search),
        ("api", EndpointCategory::Api),
        ("graphql", EndpointCategory::Api),
        (".json", EndpointCategory::Api),
        ("/v1", EndpointCategory::Api),
        ("/v2", EndpointCategory::Api),
        (".css", EndpointCategory::Static),
        (".js", EndpointCategory::Static),
        (".png", EndpointCategory::Static),
        (".jpg", EndpointCategory::Static),
        (".svg", EndpointCategory::Static),
        (".woff", EndpointCategory::Static),
    ];

    for (needle, cat) in rules {
        if url.contains(needle) {
            if category == EndpointCategory::Unknown {
                category = cat.clone();
            }
            reasons.push(format!("url contains '{needle}'"));
        }
    }

    if category == EndpointCategory::Unknown && !o.body.is_empty() {
        let low = o.body.to_ascii_lowercase();
        if low.contains("type=\"password\"") || low.contains("type='password'") {
            category = EndpointCategory::Auth;
            reasons.push("password input in body".to_string());
        } else if low.contains("enctype=\"multipart/form-data\"") {
            category = EndpointCategory::Upload;
            reasons.push("multipart form in body".to_string());
        } else if o.status == 200 && o.body.len() > 200 && !low.contains("<html") {
            category = EndpointCategory::Api;
            reasons.push("non-html 200 body".to_string());
        }
    }

    if reasons.is_empty() {
        reasons.push("no classifying evidence".to_string());
    }

    EndpointClass {
        url: o.url.clone(),
        category,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(url: &str, status: u16, headers: &[(&str, &str)], body: &str) -> Observation {
        Observation {
            url: url.to_string(),
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_string(),
        }
    }

    #[test]
    fn a_wordpress_page_is_identified_with_stacked_confidence() {
        let profile = profile(&[obs(
            "https://x.test/blog/",
            200,
            &[("Set-Cookie", "PHPSESSID=abc; HttpOnly")],
            "<div class=\"wp-content\">post</div>",
        )]);
        let wp = profile
            .technologies
            .iter()
            .find(|t| t.name == "WordPress")
            .unwrap();
        assert!(wp.confidence >= 0.95);
        assert_eq!(wp.sources.len(), 1);
        let php = profile
            .technologies
            .iter()
            .find(|t| t.name == "PHP")
            .unwrap();
        assert!(php.confidence >= 0.85);
    }

    #[test]
    fn independent_sources_raise_confidence_and_keep_provenance() {
        let profile = profile(&[
            obs(
                "https://x.test/a",
                200,
                &[("X-Powered-By", "Express")],
                "<html>ok</html>",
            ),
            obs(
                "https://x.test/b",
                200,
                &[("Set-Cookie", "connect.sid=s1")],
                "<html>ok</html>",
            ),
        ]);
        let express = profile
            .technologies
            .iter()
            .find(|t| t.name == "Express")
            .unwrap();
        assert!(
            express.confidence >= 0.93,
            "two independent sources stack: {}",
            express.confidence
        );
        assert_eq!(express.sources.len(), 2);
    }

    #[test]
    fn infrastructure_is_separated_from_the_application() {
        let profile = profile(&[obs(
            "https://x.test/",
            200,
            &[("Server", "cloudfront"), ("Set-Cookie", "__cf_bm=c1")],
            "<html>app</html>",
        )]);
        assert!(
            profile.technologies.is_empty(),
            "no app tech claimed from edge headers alone"
        );
        assert!(profile
            .infrastructure
            .iter()
            .any(|t| t.name == "CloudFront"));
        assert!(profile
            .infrastructure
            .iter()
            .any(|t| t.name == "Cloudflare"));
    }

    #[test]
    fn aws_hosts_are_infrastructure_not_the_application() {
        let profile = profile(&[obs(
            "https://portal.s3.eu-west-1.amazonaws.com/",
            200,
            &[("Server", "AmazonS3")],
            "<html>ok</html>",
        )]);
        let aws = profile
            .infrastructure
            .iter()
            .find(|t| t.name == "AWS")
            .unwrap();
        assert_eq!(aws.layer, Layer::Infrastructure);
        let s3 = profile
            .infrastructure
            .iter()
            .find(|t| t.name == "Amazon S3")
            .unwrap();
        assert!(s3.confidence >= 0.95);
    }

    #[test]
    fn endpoints_are_classified_with_reasons() {
        let profile = profile(&[
            obs(
                "https://x.test/login",
                200,
                &[],
                "<input type=\"password\">",
            ),
            obs("https://x.test/api/users", 200, &[], "{\"users\":[]"),
            obs("https://x.test/admin", 403, &[], ""),
            obs("https://x.test/static/app.css", 200, &[], "body{}"),
            obs(
                "https://x.test/reset-password",
                200,
                &[],
                "<input type=\"password\">",
            ),
        ]);
        let by_url = |u: &str| profile.endpoints.iter().find(|e| e.url == u).unwrap();
        assert_eq!(
            by_url("https://x.test/login").category,
            EndpointCategory::Auth
        );
        assert_eq!(
            by_url("https://x.test/api/users").category,
            EndpointCategory::Api
        );
        assert_eq!(
            by_url("https://x.test/admin").category,
            EndpointCategory::Admin
        );
        assert_eq!(
            by_url("https://x.test/static/app.css").category,
            EndpointCategory::Static
        );
        let reset = by_url("https://x.test/reset-password");
        assert_eq!(reset.category, EndpointCategory::Auth);
        assert!(reset.reasons.iter().any(|r| r.contains("password")));
    }

    #[test]
    fn no_fabricated_classification_without_evidence() {
        let profile = profile(&[obs("https://x.test/xyzzy", 200, &[], "")]);
        assert_eq!(profile.endpoints[0].category, EndpointCategory::Unknown);
        assert!(profile.technologies.is_empty());
        assert!(profile.infrastructure.is_empty());
    }

    #[test]
    fn graphql_is_recognized_from_shape_and_url() {
        let profile = profile(&[obs(
            "https://x.test/graphql",
            200,
            &[],
            "{\"data\":{\"user\":{\"id\":1}},\"errors\":[]}",
        )]);
        assert!(profile.technologies.iter().any(|t| t.name == "GraphQL"));
        assert_eq!(profile.endpoints[0].category, EndpointCategory::Api);
    }
}
