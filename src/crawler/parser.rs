#![allow(dead_code)]

use crate::crawler::extractor::UrlExtractor;
use crate::crawler::models::DiscoveredUrl;
use crate::crawler::normalizer::UrlNormalizer;

pub struct ContentParser;

impl ContentParser {
    pub fn parse(
        body: &str,
        content_type: &str,
        base_url: &str,
        depth: usize,
    ) -> Vec<DiscoveredUrl> {
        if UrlNormalizer::is_html_content(content_type) {
            Self::parse_html(body, base_url, depth)
        } else if UrlNormalizer::is_json_content(content_type) {
            Self::parse_json(body, base_url, depth)
        } else if UrlNormalizer::is_xml_content(content_type) {
            Self::parse_xml(body, base_url, depth)
        } else if UrlNormalizer::is_js_content(content_type) {
            Self::parse_js(body, base_url, depth)
        } else if UrlNormalizer::is_css_content(content_type) {
            Self::parse_css(body, base_url, depth)
        } else {
            vec![]
        }
    }

    fn parse_html(body: &str, base: &str, depth: usize) -> Vec<DiscoveredUrl> {
        let mut found = UrlExtractor::from_html(body, base);

        for script in inline_scripts(body) {
            for (url, _el) in UrlExtractor::from_js(&script, base) {
                found.push((url, "inline-script".into()));
            }
        }
        found
            .into_iter()
            .map(|(url, element)| DiscoveredUrl {
                url,
                method: "GET".into(),
                source_url: base.into(),
                depth: depth + 1,
                element,
            })
            .collect()
    }

    fn parse_json(body: &str, base: &str, depth: usize) -> Vec<DiscoveredUrl> {
        UrlExtractor::from_json(body, base)
            .into_iter()
            .map(|(url, element)| DiscoveredUrl {
                url,
                method: "GET".into(),
                source_url: base.into(),
                depth: depth + 1,
                element,
            })
            .collect()
    }

    fn parse_xml(body: &str, base: &str, depth: usize) -> Vec<DiscoveredUrl> {
        UrlExtractor::from_xml(body, base)
            .into_iter()
            .map(|(url, element)| DiscoveredUrl {
                url,
                method: "GET".into(),
                source_url: base.into(),
                depth: depth + 1,
                element,
            })
            .collect()
    }

    fn parse_js(body: &str, base: &str, depth: usize) -> Vec<DiscoveredUrl> {
        UrlExtractor::from_js(body, base)
            .into_iter()
            .map(|(url, element)| DiscoveredUrl {
                url,
                method: "GET".into(),
                source_url: base.into(),
                depth: depth + 1,
                element,
            })
            .collect()
    }

    fn parse_css(body: &str, base: &str, depth: usize) -> Vec<DiscoveredUrl> {
        body.lines()
            .filter(|l| l.contains("url("))
            .filter_map(|l| {
                let start = l.find("url(")? + 4;
                let end = l[start..].find(')')?;
                let u = l[start..start + end]
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if u.starts_with("data:") {
                    None
                } else {
                    Some(DiscoveredUrl {
                        url: u.to_string(),
                        method: "GET".into(),
                        source_url: base.into(),
                        depth: depth + 1,
                        element: "css".into(),
                    })
                }
            })
            .collect()
    }
}

fn inline_scripts(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let tag_start = pos + rel;
        let Some(gt_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let open_end = tag_start + gt_rel + 1;
        let is_external = lower[tag_start..open_end].contains(" src=");
        let Some(close_rel) = lower[open_end..].find("</script") else {
            break;
        };
        let close_start = open_end + close_rel;
        if !is_external {
            out.push(html[open_end..close_start].to_string());
        }
        pos = close_start + "</script".len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_script_endpoints_join_the_site_map() {
        let html = r#"<html><body><script>fetch("/api/users?id=1");</script></body></html>"#;
        let found = ContentParser::parse(html, "text/html", "https://h.test/", 0);
        assert!(
            found
                .iter()
                .any(|d| d.url.contains("/api/users") && d.element == "inline-script"),
            "inline fetch() endpoint was not discovered: {:?}",
            found.iter().map(|d| &d.url).collect::<Vec<_>>()
        );
    }

    #[test]
    fn external_script_body_is_skipped_as_inline() {
        let scripts =
            inline_scripts(r#"<script src="/app.js"></script><script>fetch('/x')</script>"#);
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].contains("/x"));
    }
}
