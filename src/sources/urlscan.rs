//! urlscan source, ported from `sources/urlscan/urlscan.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

const BASE_URL: &str = "https://urlscan.io/api/v1/search/";
const MAX_PAGES: usize = 5;
const MAX_PER_PAGE: usize = 100;

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UrlscanResponse {
    results: Option<Vec<UrlscanResult>>,
    has_more: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UrlscanResult {
    task: Option<UrlscanEntry>,
    page: Option<UrlscanEntry>,
    sort: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UrlscanEntry {
    domain: Option<String>,
    url: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "urlscan"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        true
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::RequiredKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let ring = KeyRing::new(ctx.keys.clone());
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let query = search_query(&ctx.domain);
        let encoded_query = urlencoding::encode(&query).into_owned();
        let mut search_after = String::new();

        for _ in 0..MAX_PAGES {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let mut search_url = format!("{BASE_URL}?q={encoded_query}&size={MAX_PER_PAGE}");
            if !search_after.is_empty() {
                search_url.push_str("&search_after=");
                search_url.push_str(&urlencoding::encode(&search_after));
            }

            let name = ctx.name();
            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let url = search_url.clone();
                    async move { session.get(name, &url, "", &[("api-key", &key)]).await }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let data: UrlscanResponse = match resp.json() {
                Ok(d) => d,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let results = data.results.unwrap_or_default();
            for result in &results {
                let mut candidates: Vec<&str> = Vec::with_capacity(4);
                if let Some(task) = &result.task {
                    if let Some(d) = task.domain.as_deref().filter(|s| !s.is_empty()) {
                        candidates.push(d);
                    }
                    if let Some(u) = task.url.as_deref().filter(|s| !s.is_empty()) {
                        if let Some(host) = extract_hostname(u) {
                            candidates.push(host);
                        }
                    }
                }
                if let Some(page) = &result.page {
                    if let Some(d) = page.domain.as_deref().filter(|s| !s.is_empty()) {
                        candidates.push(d);
                    }
                    if let Some(u) = page.url.as_deref().filter(|s| !s.is_empty()) {
                        if let Some(host) = extract_hostname(u) {
                            candidates.push(host);
                        }
                    }
                }

                for candidate in candidates {
                    if candidate.is_empty() {
                        continue;
                    }
                    for subdomain in ctx.session.extractor.extract(candidate) {
                        if !ctx.out.subdomain(subdomain).await {
                            return;
                        }
                    }
                }
            }

            if !data.has_more || results.is_empty() {
                break;
            }

            let Some(last) = results.last() else { break };
            let sort = last.sort.as_deref().unwrap_or(&[]);
            if sort.is_empty() {
                break;
            }

            search_after = sort
                .iter()
                .map(format_sort_value)
                .collect::<Vec<String>>()
                .join(",");
        }
    }
}

fn search_query(domain: &str) -> String {
    if is_apex(domain) {
        format!("page.apexDomain:{domain} OR task.apexDomain:{domain}")
    } else {
        format!("page.domain:{domain} OR task.domain:{domain}")
    }
}

/// Heuristic eTLD+1 check without a full public suffix list crate: 2-label domains
/// and 3-label ccTLD second-level domains (e.g. `example.co.uk`) are treated as apex.
fn is_apex(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    match labels.len() {
        0..=2 => true,
        3 => {
            let tld = labels[2];
            let sld = labels[1].to_ascii_lowercase();
            tld.len() == 2
                && matches!(
                    sld.as_str(),
                    "ac" | "ad"
                        | "asn"
                        | "biz"
                        | "co"
                        | "com"
                        | "ed"
                        | "edu"
                        | "gen"
                        | "go"
                        | "gob"
                        | "gouv"
                        | "gov"
                        | "gr"
                        | "id"
                        | "ind"
                        | "info"
                        | "lg"
                        | "ltd"
                        | "me"
                        | "mil"
                        | "ne"
                        | "net"
                        | "nom"
                        | "or"
                        | "org"
                        | "plc"
                        | "pp"
                        | "sch"
                )
        }
        _ => false,
    }
}

fn extract_hostname(raw_url: &str) -> Option<&str> {
    let after_scheme = if let Some((_, rest)) = raw_url.split_once("://") {
        rest
    } else if let Some(rest) = raw_url.strip_prefix("//") {
        rest
    } else {
        raw_url
    };
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.starts_with('[') {
        host_port.split_once(']').map(|(h, _)| h.trim_start_matches('['))
    } else {
        Some(host_port.split_once(':').map_or(host_port, |(h, _)| h))
    }
}

fn format_sort_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                format!("{f:.0}")
            } else {
                n.to_string()
            }
        }
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "<nil>".to_string(),
        other => other.to_string(),
    }
}
