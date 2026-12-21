use crate::network::models::{HttpHeader, HttpRequest};

pub const INJECTABLE_HEADERS: &[&str] = &[
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Original-URL",
    "X-Api-Version",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    Query(String),
    Header(String),
    Cookie(String),
    BodyForm(String),
    BodyJson(String),
}

impl Point {
    pub fn label(&self) -> String {
        match self {
            Point::Query(n) => format!("query parameter '{n}'"),
            Point::Header(n) => format!("header '{n}'"),
            Point::Cookie(n) => format!("cookie '{n}'"),
            Point::BodyForm(n) => format!("form body field '{n}'"),
            Point::BodyJson(n) => format!("JSON body field '{n}'"),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Point::Query(n)
            | Point::Header(n)
            | Point::Cookie(n)
            | Point::BodyForm(n)
            | Point::BodyJson(n) => n,
        }
    }
}

pub fn param_names(base: &HttpRequest, defaults: &[&str]) -> Vec<String> {
    let mut names = own_param_names(base);
    for d in defaults {
        if !names.iter().any(|n| n == d) {
            names.push((*d).to_string());
        }
    }
    names
}

fn own_param_names(req: &HttpRequest) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(u) = url::Url::parse(&req.url) {
        for (k, _) in u.query_pairs() {
            let k = k.into_owned();
            if !names.contains(&k) {
                names.push(k);
            }
        }
    }
    for (k, _) in &req.query_params {
        if !names.contains(k) {
            names.push(k.clone());
        }
    }
    names
}

fn set_header(req: &mut HttpRequest, name: &str, value: &str) {
    req.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
    req.headers.push(HttpHeader {
        name: name.to_string(),
        value: value.to_string(),
    });
}

pub fn variants(base: &HttpRequest, params: &[&str], value: &str) -> Vec<HttpRequest> {
    let mut out = Vec::new();

    let own = own_param_names(base);
    let mut names: Vec<String> = own;
    for p in params {
        if !names.iter().any(|n| n == p) {
            names.push((*p).to_string());
        }
    }
    let params: Vec<&str> = names.iter().map(|s| s.as_str()).collect();

    for p in &params {
        let mut r = base.clone();
        crate::scanner::payload::inserter::set_query_param(&mut r, p, value);
        out.push(r);
    }
    for h in INJECTABLE_HEADERS {
        let mut r = base.clone();
        set_header(&mut r, h, value);
        out.push(r);
    }

    {
        let mut r = base.clone();
        set_header(&mut r, "Cookie", &format!("probe={value}"));
        out.push(r);
    }

    for p in &params {
        let mut form = base.clone();
        form.method = "POST".into();
        set_header(
            &mut form,
            "Content-Type",
            "application/x-www-form-urlencoded",
        );
        form.body = crate::network::models::HttpBody::Text(format!("{p}={}", urlencode(value)));
        out.push(form);

        let mut json = base.clone();
        json.method = "POST".into();
        set_header(&mut json, "Content-Type", "application/json");
        json.body = crate::network::models::HttpBody::Text(format!(
            "{{{}:{}}}",
            json_str(p),
            json_str(value)
        ));
        out.push(json);
    }
    out
}

fn urlencode(v: &str) -> String {
    v.replace('%', "%25")
        .replace('&', "%26")
        .replace('=', "%3D")
        .replace(' ', "%20")
        .replace('+', "%2B")
}

fn form_decode(v: &str) -> String {
    v.replace("%3D", "=")
        .replace("%26", "&")
        .replace("%20", " ")
        .replace("%2B", "+")
        .replace("%25", "%")
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn unreflected(body: &str, known: &[String]) -> String {
    let mut out = body.to_string();

    let mut ordered: Vec<&String> = known.iter().collect();
    ordered.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for p in ordered {
        let html = p
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;");
        let url: String = url::form_urlencoded::byte_serialize(p.as_bytes()).collect();
        for form in [p.as_str(), html.as_str(), url.as_str()] {
            if !form.is_empty() {
                out = out.replace(form, "");
            }
        }
    }
    out
}

pub fn injected(req: &HttpRequest, known: &[String]) -> Option<(Point, String)> {
    if let crate::network::models::HttpBody::Text(body) = &req.body {
        let ct = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.to_ascii_lowercase())
            .unwrap_or_default();
        if ct.contains("json") {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(body)
            {
                for (k, v) in &map {
                    if let Some(s) = v.as_str() {
                        if known.iter().any(|p| p == s) {
                            return Some((Point::BodyJson(k.clone()), s.to_string()));
                        }
                    }
                }
            }
        } else if let Some((name, raw)) = body.split_once('=') {
            let decoded = form_decode(raw);
            if known.iter().any(|p| p == &decoded) {
                return Some((Point::BodyForm(name.to_string()), decoded));
            }
        }
    }
    for (k, v) in &req.query_params {
        if known.iter().any(|p| p == v) {
            return Some((Point::Query(k.clone()), v.clone()));
        }
    }
    for h in &req.headers {
        if h.name.eq_ignore_ascii_case("cookie") {
            if let Some((_, v)) = h.value.split_once('=') {
                if known.iter().any(|p| p == v.trim()) {
                    return Some((Point::Cookie("probe".into()), v.trim().to_string()));
                }
            }
        } else if INJECTABLE_HEADERS
            .iter()
            .any(|ih| ih.eq_ignore_ascii_case(&h.name))
            && known.iter().any(|p| p == &h.value)
        {
            return Some((Point::Header(h.name.clone()), h.value.clone()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::models::HttpBody;

    fn base() -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: "https://h.test/".into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn variants_cover_query_headers_and_cookie() {
        let vs = variants(&base(), &["id"], "PAYLOAD");

        assert_eq!(vs.len(), (1 + 2) + INJECTABLE_HEADERS.len() + 1);
        assert!(vs.iter().any(|r| r
            .query_params
            .iter()
            .any(|(k, v)| k == "id" && v == "PAYLOAD")));
        assert!(vs.iter().any(|r| r
            .headers
            .iter()
            .any(|h| h.name == "X-Forwarded-For" && h.value == "PAYLOAD")));
        assert!(vs.iter().any(|r| r
            .headers
            .iter()
            .any(|h| h.name == "Cookie" && h.value.contains("PAYLOAD"))));
    }

    #[test]
    fn the_targets_own_parameter_is_tested_and_replaced() {
        let mut b = base();
        b.url = "https://h.test/p?name=a&id=1".into();
        let vs = variants(&b, &["id"], "PAYLOAD");

        let n = vs
            .iter()
            .find(|r| {
                r.query_params
                    .iter()
                    .any(|(k, v)| k == "name" && v == "PAYLOAD")
            })
            .unwrap();
        assert!(!n.url.contains("name=a"), "{}", n.url);
        assert!(n.url.contains("id=1"));
    }

    #[test]
    fn echoed_payload_is_not_a_fingerprint() {
        let known = vec!["</xsl:template>".to_string()];
        let echoed = "Hello &lt;/xsl:template&gt; and </xsl:template> and %3C%2Fxsl%3Atemplate%3E";
        assert!(!unreflected(echoed, &known).contains("xsl:template"));

        assert!(unreflected("XSLT error: xsl:template match", &known).contains("xsl:template"));
    }

    #[test]
    fn a_payload_that_is_a_prefix_of_another_leaves_no_tail() {
        let known = vec![
            "http://m/latest/".to_string(),
            "http://m/latest/iam/security-credentials/".to_string(),
        ];
        let out = unreflected("Hello http://m/latest/iam/security-credentials/", &known);
        assert!(!out.contains("security-credentials"), "{out}");
    }

    #[test]
    fn injected_finds_each_point() {
        let known = vec!["PAYLOAD".to_string()];
        let vs = variants(&base(), &["id"], "PAYLOAD");
        let q = vs.iter().find(|r| !r.query_params.is_empty()).unwrap();
        assert!(matches!(injected(q, &known), Some((Point::Query(_), _))));
        let h = vs
            .iter()
            .find(|r| r.headers.iter().any(|h| h.name == "Referer"))
            .unwrap();
        assert!(matches!(injected(h, &known), Some((Point::Header(_), _))));
        let c = vs
            .iter()
            .find(|r| r.headers.iter().any(|h| h.name == "Cookie"))
            .unwrap();
        assert!(matches!(injected(c, &known), Some((Point::Cookie(_), _))));
    }

    #[test]
    fn injected_is_none_when_no_payload_present() {
        assert!(injected(&base(), &["PAYLOAD".to_string()]).is_none());
    }

    #[test]
    fn variants_include_form_and_json_body() {
        let vs = variants(&base(), &["id"], "PAYLOAD");
        assert!(vs.iter().any(
            |r| r.method == "POST" && matches!(&r.body, HttpBody::Text(b) if b == "id=PAYLOAD")
        ));
        assert!(vs.iter().any(|r| r.method == "POST"
            && matches!(&r.body, HttpBody::Text(b) if b == r#"{"id":"PAYLOAD"}"#)));
    }

    #[test]
    fn injected_finds_body_points() {
        let known = vec!["PAYLOAD".to_string()];
        let vs = variants(&base(), &["id"], "PAYLOAD");
        let form = vs
            .iter()
            .find(|r| matches!(&r.body, HttpBody::Text(b) if b.starts_with("id=")))
            .unwrap();
        assert!(matches!(
            injected(form, &known),
            Some((Point::BodyForm(_), _))
        ));
        let json = vs
            .iter()
            .find(|r| matches!(&r.body, HttpBody::Text(b) if b.starts_with('{')))
            .unwrap();
        assert!(matches!(
            injected(json, &known),
            Some((Point::BodyJson(_), _))
        ));
    }

    #[test]
    fn form_value_with_special_chars_round_trips() {
        let known = vec!["a=b&c d".to_string()];
        let vs = variants(&base(), &["q"], "a=b&c d");
        let form = vs
            .iter()
            .find(|r| matches!(&r.body, HttpBody::Text(b) if b.starts_with("q=")))
            .unwrap();
        assert!(matches!(
            injected(form, &known),
            Some((Point::BodyForm(_), _))
        ));
    }
}
