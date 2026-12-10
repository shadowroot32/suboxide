//! Domain preprocessing, validation and filter compilation, ported from
//! `pkg/runner/util.go` and `pkg/runner/validate.go`.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use regex::Regex;

pub fn strip_wildcard_prefix(s: &str) -> String {
    s.replace("•.", "").replace('•', "").replace("*.", "")
}

pub fn preprocess_domain(s: &str) -> String {
    let mut s = s.to_string();
    // Strip trailing/inline comments (`# ...`) and trim quotes/whitespace.
    if let Some((before, _)) = s.split_once('#') {
        s = before.to_string();
    }
    let s = s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`'));
    let mut s = s.to_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    s.trim_end_matches('.').to_string()
}

pub fn normalize_subdomain(s: &str) -> String {
    s.trim().to_lowercase().trim_end_matches('.').to_string()
}

pub fn source_subdomain(value: &str) -> String {
    let lower = value.trim().to_lowercase();
    let host = source_host(&lower);
    strip_wildcard_prefix(&normalize_subdomain(host))
}

fn source_host(s: &str) -> &str {
    let s = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
        .unwrap_or(s);
    let s = match s.find(['/', '?', '#']) {
        Some(i) => &s[..i],
        None => s,
    };
    if let Some((host, port)) = s.split_once(':') {
        if is_port(port) {
            return host;
        }
    }
    s
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_valid_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return false;
        }
    }
    true
}

pub fn load_from_file(path: &str) -> Result<Vec<String>> {
    let file = File::open(path).with_context(|| format!("could not open {path}"))?;
    let reader = BufReader::new(file);
    let mut items = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let item = preprocess_domain(&line);
        if !item.is_empty() {
            items.push(item);
        }
    }
    Ok(items)
}

/// Expands comma-separated items or file paths (like `goflags.FileNormalizedStringSliceOptions`).
pub fn expand_slice_or_file(values: &[String], normalize: bool) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if Path::new(trimmed).is_file() {
            let content = std::fs::read_to_string(trimmed)
                .with_context(|| format!("could not read {trimmed}"))?;
            for line in content.lines() {
                for part in line.split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        out.push(if normalize { p.to_lowercase() } else { p.to_string() });
                    }
                }
            }
        } else {
            for part in trimmed.split(',') {
                let p = part.trim();
                if !p.is_empty() {
                    out.push(if normalize { p.to_lowercase() } else { p.to_string() });
                }
            }
        }
    }
    Ok(out)
}

pub fn compile_filters(
    option: &str,
    globs: &[String],
    regexes: &[String],
) -> Result<Vec<Regex>> {
    let mut compiled = Vec::with_capacity(globs.len() + regexes.len());
    for g in globs {
        let pat = format!("^{}$", g.replace('.', "\\.").replace('*', ".*"));
        let re = Regex::new(&pat)
            .map_err(|e| anyhow!("invalid value for {option} option {g:?}: {e}"))?;
        compiled.push(re);
    }
    for r in regexes {
        let re = Regex::new(r)
            .map_err(|e| anyhow!("invalid value for {option}-regex option {r:?}: {e}"))?;
        compiled.push(re);
    }
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_strips() {
        assert_eq!(preprocess_domain("https://Example.COM/foo"), "example.com");
        assert_eq!(source_subdomain("*.api.example.com:443/path"), "api.example.com");
        assert!(is_valid_subdomain("a-1.example.com"));
        assert!(!is_valid_subdomain("-bad.example.com"));
        assert!(!is_valid_subdomain("bad..example.com"));
    }
}
