use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=static/index.html");

    let html = fs::read_to_string("static/index.html").expect("read static/index.html");
    let compacted = compact_style_block(&html);
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("index.html");
    fs::write(out, compacted).expect("write compacted index.html");
}

/// Strip CSS comments, blank lines, and line indentation inside `<style>...</style>`
/// while keeping HTML and `<script>` verbatim (ADR-0007 minimal binary-size budget).
fn compact_style_block(html: &str) -> String {
    let Some((pre, rest)) = html.split_once("<style>") else {
        return html.to_owned();
    };
    let Some((css, post)) = rest.split_once("</style>") else {
        return html.to_owned();
    };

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

    let mut out = String::with_capacity(pre.len() + compact_css.len() + post.len() + 15);
    out.push_str(pre);
    out.push_str("<style>");
    out.push_str(&compact_css);
    out.push_str("</style>");
    out.push_str(post);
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
