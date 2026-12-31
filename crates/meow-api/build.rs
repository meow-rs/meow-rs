use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=static/index.html");

    let html = fs::read_to_string("static/index.html").expect("read static/index.html");
    let compacted = compact_html(&html);
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("index.html");
    fs::write(out, compacted).expect("write compacted index.html");
}

/// Compact embedded `static/index.html` for the ADR-0007 minimal binary-size budget:
/// - `<style>`: strip CSS comments, blank lines, and indentation.
/// - HTML markup: strip `<!-- ... -->` comments, blank lines, and line indentation
///   (only when no `<pre>`/`<textarea>` literal blocks are present).
/// - `<script>`: strip blank lines, whole-line `//` comments, and leading indentation
///   outside multi-line template literals while preserving newlines (ASI-safe).
fn compact_html(html: &str) -> String {
    let Some((pre, rest)) = html.split_once("<style>") else {
        return html.to_owned();
    };
    let Some((css, after_style)) = rest.split_once("</style>") else {
        return html.to_owned();
    };
    let Some((markup, after_script_open)) = after_style.split_once("<script>") else {
        return html.to_owned();
    };
    let Some((js, tail)) = after_script_open.split_once("</script>") else {
        return html.to_owned();
    };

    let compact_css = compact_css_block(css);
    let compact_markup = compact_markup_block(markup);
    let compact_js = compact_js_block(js);

    let mut out = String::with_capacity(
        pre.len() + compact_css.len() + compact_markup.len() + compact_js.len() + tail.len() + 32,
    );
    out.push_str(pre);
    out.push_str("<style>");
    out.push_str(&compact_css);
    out.push_str("</style>");
    out.push_str(&compact_markup);
    out.push_str("<script>");
    out.push_str(&compact_js);
    out.push_str("</script>");
    out.push_str(tail);
    out
}

fn compact_css_block(css: &str) -> String {
    let stripped = strip_css_comments(css);
    let mut compact_css = String::with_capacity(stripped.len());
    for line in stripped.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(prev) = compact_css.as_bytes().last().copied() {
            if !matches!(prev, b'{' | b'}' | b';' | b',' | b':') {
                compact_css.push(' ');
            }
        }
        compact_css.push_str(trimmed);
    }
    compact_css
}

fn compact_markup_block(markup: &str) -> String {
    let lower = markup.to_ascii_lowercase();
    if lower.contains("<pre") || lower.contains("<textarea") {
        return markup.to_owned();
    }
    let stripped = strip_html_comments(markup);
    let mut out = String::with_capacity(stripped.len());
    for line in stripped.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push('\n');
        out.push_str(trimmed);
    }
    out.push('\n');
    out
}

fn strip_html_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn compact_js_block(js: &str) -> String {
    let mut out = String::with_capacity(js.len());
    let mut in_template = false;
    let mut in_block_comment = false;

    for line in js.lines() {
        if in_template || in_block_comment {
            out.push('\n');
            out.push_str(line);
        } else {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }
            out.push('\n');
            out.push_str(trimmed);
        }

        // Track multi-line template literals and block comments conservatively.
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if in_block_comment {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if !in_template && bytes[i] == b'/' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'/' {
                    break;
                }
                if bytes[i + 1] == b'*' {
                    in_block_comment = true;
                    i += 2;
                    continue;
                }
            }
            if bytes[i] == b'`' {
                in_template = !in_template;
            }
            i += 1;
        }
    }
    out.push('\n');
    out
}

fn strip_css_comments(css: &str) -> String {
    let bytes = css.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i]);
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b);
        i += 1;
    }

    String::from_utf8(out).expect("CSS remains valid UTF-8")
}
