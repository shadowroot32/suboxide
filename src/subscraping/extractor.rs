//! Regex based subdomain extractor, ported from `extractor.go`.

use anyhow::Result;
use regex::Regex;

/// Finds hostnames ending in a given domain inside arbitrary text.
#[derive(Debug, Clone)]
pub struct RegexSubdomainExtractor {
    re: Regex,
}

impl RegexSubdomainExtractor {
    pub fn new(domain: &str) -> Result<Self> {
        // The domain is escaped so its dots match literally.
        let re = Regex::new(&format!(r"(?i)[a-zA-Z0-9\*_.-]+\.{}", regex::escape(domain)))?;
        Ok(Self { re })
    }

    /// Returns every complete hostname match, lower-cased. A match that is
    /// only the prefix of a longer host (`foo.example.com.evil.org`) is skipped.
    pub fn extract(&self, text: &str) -> Vec<String> {
        self.re
            .find_iter(text)
            .filter(|m| !hostname_continues(text.as_bytes(), m.end()))
            .map(|m| m.as_str().to_lowercase())
            .collect()
    }
}

fn hostname_continues(text: &[u8], end: usize) -> bool {
    if end >= text.len() {
        return false;
    }
    let b = text[end];
    if is_label_byte(b) {
        return true;
    }
    if b == b'.' {
        return end + 1 < text.len() && is_label_start(text[end + 1]);
    }
    false
}

fn is_label_byte(b: u8) -> bool {
    is_label_start(b) || b == b'-' || b == b'_'
}

fn is_label_start(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_skips_continuations() {
        let e = RegexSubdomainExtractor::new("example.com").unwrap();
        assert_eq!(e.extract("see WWW.Example.com and api.example.com."), vec!["www.example.com", "api.example.com"]);
        assert!(e.extract("foo.example.com.evil.org").is_empty());
        assert!(e.extract("fooXexampleXcom").is_empty());
    }
}
