#![allow(dead_code)]

use crate::network::models::{HttpBody, HttpHeader, HttpRequest};
use crate::scanner::payload::models::InsertionPoint;

pub fn set_query_param(request: &mut HttpRequest, key: &str, value: &str) {
    if let Ok(mut u) = url::Url::parse(&request.url) {
        let all: Vec<(String, String)> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if all.iter().any(|(k, _)| k == key) {
            let kept: Vec<(String, String)> = all.into_iter().filter(|(k, _)| k != key).collect();
            u.set_query(None);
            if !kept.is_empty() {
                u.query_pairs_mut().extend_pairs(kept);
            }
            request.url = u.to_string();
        }
    }
    request.query_params.retain(|(k, _)| k != key);
    request
        .query_params
        .push((key.to_string(), value.to_string()));
}

pub fn insert(request: &mut HttpRequest, point: &InsertionPoint, value: &str) {
    match point {
        InsertionPoint::QueryParam(key) => set_query_param(request, key, value),
        InsertionPoint::PathParam(key) => {
            request.url = request.url.replace(&format!("{{{}}}", key), value);
        }
        InsertionPoint::Header(name) => {
            if let Some(h) = request
                .headers
                .iter_mut()
                .find(|h| h.name.eq_ignore_ascii_case(name))
            {
                h.value = value.to_string();
            } else {
                request.headers.push(HttpHeader {
                    name: name.clone(),
                    value: value.to_string(),
                });
            }
        }
        InsertionPoint::Cookie(name) => {
            request.cookies.retain(|c| &c.name != name);
            request.cookies.push(crate::network::models::HttpCookie {
                name: name.clone(),
                value: value.to_string(),
                domain: None,
                path: None,
                secure: false,
                http_only: false,
                expires: None,
            });
        }
        InsertionPoint::JsonValue(key) => {
            request.body = HttpBody::Text(format!("{{\"{}\":\"{}\"}}", key, value));
        }
        InsertionPoint::XmlValue(key) => {
            request.body = HttpBody::Text(format!("<{}>{}</{}>", key, value, key));
        }
        InsertionPoint::FormField(key) => {
            if let HttpBody::Text(ref body) = request.body {
                let kept: Vec<String> = body
                    .split('&')
                    .filter(|p| !p.is_empty() && p.split('=').next() != Some(key.as_str()))
                    .map(|s| s.to_string())
                    .collect();
                let mut parts = kept;
                parts.push(format!("{}={}", key, value));
                request.body = HttpBody::Text(parts.join("&"));
            } else {
                request.body = HttpBody::Text(format!("{}={}", key, value));
            }
        }
        InsertionPoint::MultipartField(key) => {
            request.body = HttpBody::Text(format!("--boundary\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{}\r\n--boundary--", key, value));
        }
        InsertionPoint::RawBody => {
            request.body = HttpBody::Text(value.to_string());
        }
    }
}

pub fn insert_all(
    request: &HttpRequest,
    points: &[InsertionPoint],
    value: &str,
) -> Vec<HttpRequest> {
    points
        .iter()
        .map(|point| {
            let mut req = request.clone();
            insert(&mut req, point, value);
            req
        })
        .collect()
}

#[cfg(test)]
mod replace_tests {
    use super::*;

    fn req(url: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            cookies: vec![],
            body: HttpBody::Empty,
            query_params: vec![],
        }
    }

    #[test]
    fn query_param_replaces_the_targets_own_value() {
        let mut r = req("http://h/x?id=1&keep=2");
        insert(&mut r, &InsertionPoint::QueryParam("id".into()), "'");
        assert_eq!(r.url, "http://h/x?keep=2");
        assert_eq!(r.query_params, vec![("id".to_string(), "'".to_string())]);
    }

    #[test]
    fn query_param_is_added_when_absent() {
        let mut r = req("http://h/x");
        insert(&mut r, &InsertionPoint::QueryParam("q".into()), "v");
        assert_eq!(r.query_params.len(), 1);
    }

    #[test]
    fn form_field_replaces_instead_of_duplicating() {
        let mut r = req("http://h/x");
        r.body = HttpBody::Text("a=1&b=2".into());
        insert(&mut r, &InsertionPoint::FormField("a".into()), "z");
        assert_eq!(r.body.as_text(), Some("b=2&a=z"));
    }
}
