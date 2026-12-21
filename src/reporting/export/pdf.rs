use crate::reporting::export::ReportExporter;
use crate::reporting::models::{OutputFormat, ReportData};

const PAGE_W: usize = 595;
const PAGE_H: usize = 842;
const MARGIN: usize = 50;
const LINE_H: usize = 14;
const BODY_W: usize = 95;

const BODY: u8 = 1;
const HEAD: u8 = 2;

pub struct PdfExporter;

impl ReportExporter for PdfExporter {
    fn format(&self) -> OutputFormat {
        OutputFormat::Pdf
    }
    fn file_extension(&self) -> &'static str {
        "pdf"
    }

    fn export(&self, data: &ReportData) -> String {
        build(data)
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let code = c as u32;
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\n' | '\r' | '\t' => out.push(' '),
            _ if code < 32 => {}
            c if code < 256 => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            let candidate_len =
                line.chars().count() + if line.is_empty() { 0 } else { 1 } + word.chars().count();
            if !line.is_empty() && candidate_len > width {
                out.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);

            while line.chars().count() > width + 40 {
                let cut: usize = line
                    .char_indices()
                    .nth(width + 40)
                    .map(|(i, _)| i)
                    .unwrap_or(line.len());
                out.push(line[..cut].to_string());
                line.drain(..cut);
            }
        }
        out.push(line);
    }
    out
}

struct Line {
    font: u8,
    size: usize,
    text: Option<String>,
}

fn heading(text: &str) -> Line {
    Line {
        font: HEAD,
        size: 11,
        text: Some(text.to_string()),
    }
}

fn body_line(text: &str) -> Line {
    Line {
        font: BODY,
        size: 10,
        text: Some(text.to_string()),
    }
}

fn title_line(text: &str) -> Line {
    Line {
        font: HEAD,
        size: 16,
        text: Some(text.to_string()),
    }
}

fn spacer() -> Line {
    Line {
        font: BODY,
        size: 6,
        text: None,
    }
}

fn layout(data: &ReportData) -> Vec<Line> {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(title_line("Sentinel assessment report"));
    lines.push(spacer());
    lines.push(heading(&escape(&format!(
        "Project: {}",
        data.assessment_name
    ))));
    lines.push(body_line(&format!(
        "Target: {}",
        escape(&data.assessment_target)
    )));
    lines.push(body_line(&format!("Scope: {}", escape(&data.scope))));
    lines.push(body_line(&format!(
        "Generated: {}",
        data.generated_at.to_rfc3339()
    )));
    lines.push(spacer());
    lines.push(heading("Findings"));
    lines.push(body_line(&format!(
        "{} findings — Critical: {}, High: {}, Medium: {}, Low: {}, Informational: {}",
        data.total_findings,
        data.severity_counts.critical,
        data.severity_counts.high,
        data.severity_counts.medium,
        data.severity_counts.low,
        data.severity_counts.informational,
    )));

    for (i, f) in data.findings.iter().enumerate() {
        lines.push(spacer());
        lines.push(heading(&format!(
            "{}. {} [{} / {}]",
            i + 1,
            escape(&f.title),
            f.severity,
            f.confidence
        )));
        if !f.description.is_empty() {
            for l in wrap(&escape(&f.description), BODY_W) {
                lines.push(body_line(&l));
            }
        }
        if !f.impact.is_empty() {
            lines.push(body_line(&format!("Impact: {}", escape(&f.impact))));
        }
        if !f.evidence.is_empty() {
            lines.push(body_line("Evidence:"));
            for e in &f.evidence {
                for l in wrap(&format!("  {}", escape(e)), BODY_W + 2) {
                    lines.push(body_line(&l));
                }
            }
        }
        if !f.recommendation.is_empty() {
            for l in wrap(
                &format!("Recommendation: {}", escape(&f.recommendation)),
                BODY_W,
            ) {
                lines.push(body_line(&l));
            }
        }
        if !f.references.is_empty() {
            for l in wrap(&format!("References: {}", escape(&f.references)), BODY_W) {
                lines.push(body_line(&l));
            }
        }
    }
    lines
}

fn pages_of(lines: &[Line]) -> Vec<Vec<String>> {
    let mut pages: Vec<Vec<String>> = Vec::new();
    let mut page: Vec<String> = Vec::new();
    let mut y = PAGE_H - MARGIN;
    for line in lines {
        if y < MARGIN + LINE_H {
            pages.push(std::mem::take(&mut page));
            y = PAGE_H - MARGIN;
        }
        if let Some(text) = &line.text {
            page.push(format!(
                "BT /F{} {} Tf {} {} Td ({}) Tj ET",
                line.font,
                line.size,
                MARGIN,
                y,
                escape(text)
            ));
        }
        y = y.saturating_sub(if line.size >= 16 {
            LINE_H * 2
        } else {
            line.size / 6 * 2 + LINE_H
        });
    }
    if !page.is_empty() || pages.is_empty() {
        pages.push(page);
    }
    pages
}

fn build(data: &ReportData) -> String {
    let pages = pages_of(&layout(data));
    let page_count = pages.len();

    let mut objects: Vec<String> = Vec::new();
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".into());
    let kids: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", 5 + 2 * i))
        .collect();
    objects.push(format!(
        "<< /Type /Pages /Kids [{}] /Count {page_count} >>",
        kids.join(" ")
    ));
    objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(),
    );
    objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .into(),
    );
    for (i, content) in pages.iter().enumerate() {
        let content_obj = 6 + 2 * i;
        let stream = content.join("\n");
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj} 0 R >>"
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{stream}\nendstream",
            stream.len()
        ));
    }

    let mut out = String::from("%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len() + 1);
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.push_str(&format!("{} 0 obj\n{obj}\nendobj\n", i + 1));
    }
    let xref_at = out.len();
    out.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    out.push_str("0000000000 65535 f \n");
    for o in &offsets {
        out.push_str(&format!("{o:010} 00000 n \n"));
    }
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
        objects.len() + 1
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporting::models::{FindingSummary, SeverityCounts};

    fn data(findings: usize) -> ReportData {
        let mut f = Vec::new();
        for i in 0..findings {
            f.push(FindingSummary {
                title: format!("Finding {i}: special chars ( \\ ) and unicode مرحبا"),
                severity: "High".into(),
                confidence: "High".into(),
                description: "A description long enough to wrap across several lines so the wrapping logic is exercised. ".repeat(3),
                impact: String::new(),
                recommendation: "Fix it.".into(),
                evidence: vec!["GET / HTTP/1.1 (curl)".into(), "Response: 200 OK".into()],
                references: "CWE-79".into(),
                cwe: None,
                owasp_category: None,
            });
        }
        ReportData {
            assessment_name: "Portal test".into(),
            assessment_target: "https://portal.example.test".into(),
            scope: "portal.example.test".into(),
            duration: String::new(),
            total_findings: findings,
            findings: f,
            severity_counts: SeverityCounts {
                high: findings,
                ..Default::default()
            },
            generated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn the_xref_table_points_at_real_objects() {
        let pdf = build(&data(3));
        assert!(pdf.starts_with("%PDF-1.4\n"));
        assert!(pdf.trim_end().ends_with("%%EOF"));

        let start = pdf.rfind("startxref").unwrap() + "startxref\n".len();
        let end = pdf[start..].find('\n').unwrap();
        let xref_at: usize = pdf[start..start + end].parse().unwrap();
        assert!(
            pdf[xref_at..].starts_with("xref\n"),
            "startxref must point at the xref keyword"
        );

        let table = &pdf[xref_at..];
        let entries: Vec<&str> = table
            .lines()
            .skip(2)
            .take_while(|l| l.ends_with("n ") || l.ends_with("f "))
            .collect();
        for (i, entry) in entries.iter().enumerate().skip(1) {
            let offset: usize = entry[..10].parse().unwrap();
            assert!(
                pdf[offset..].starts_with(&format!("{i} 0 obj")),
                "object {i} must start at its xref offset"
            );
        }
    }

    #[test]
    fn text_is_escaped_and_ascii_only() {
        let pdf = build(&data(1));

        assert!(pdf.bytes().all(|b| b < 128), "PDF must be pure ASCII");

        assert!(pdf.contains("\\("));
        assert!(pdf.contains("\\\\"));

        assert!(pdf.contains("?????"), "non-Latin-1 text is replaced");
    }

    #[test]
    fn more_findings_mean_more_pages() {
        let one = pages_of(&layout(&data(1))).len();
        let many = pages_of(&layout(&data(40))).len();
        assert!(many > one, "40 findings must spill to more pages than 1");
        for page in pages_of(&layout(&data(40))) {
            let s = page.join("\n");
            assert!(s.contains("Tj"), "every page draws text");
        }
    }

    #[test]
    fn the_report_contents_are_present() {
        let pdf = build(&data(2));
        assert!(pdf.contains("Sentinel assessment report"));
        assert!(pdf.contains("portal.example.test"));
        assert!(pdf.contains("Finding 1"));
        assert!(pdf.contains("Recommendation: Fix it."));
        assert!(pdf.contains("Critical: 0, High: 2"));
    }

    #[test]
    fn wrap_respects_the_width() {
        let lines = wrap(&"word ".repeat(200), 80);
        assert!(lines.iter().all(|l| l.chars().count() <= 80 + 40));
        assert!(lines.len() > 10);
    }
}
