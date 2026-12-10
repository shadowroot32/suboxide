//! github source, ported from `sources/github/github.go` and `tokenmanager.go`.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures::future::join_all;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;

use crate::subscraping::extractor::RegexSubdomainExtractor;
use crate::subscraping::{Emitter, KeyRequirement, Session, Source, SourceCtx, StatusCodeError};

#[derive(Deserialize, Default)]
struct TextMatch {
    #[serde(default)]
    fragment: String,
}

#[derive(Deserialize, Default)]
struct Item {
    #[serde(default)]
    #[allow(dead_code)]
    name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    text_matches: Vec<TextMatch>,
}

#[derive(Deserialize, Default)]
struct SearchResponse {
    #[serde(default)]
    #[allow(dead_code)]
    total_count: i64,
    #[serde(default)]
    items: Vec<Item>,
}

struct Token {
    hash: String,
    retry_after: i64,
    exceeded_time: Option<Instant>,
}

struct TokenManager {
    current: usize,
    pool: Vec<Token>,
}

impl TokenManager {
    fn new(keys: Vec<String>) -> Self {
        let pool = keys
            .into_iter()
            .map(|hash| Token { hash, retry_after: 0, exceeded_time: None })
            .collect();
        Self { current: 0, pool }
    }

    fn len(&self) -> usize {
        self.pool.len()
    }

    fn reset_exceeded_tokens(&mut self) {
        for token in &mut self.pool {
            if token.retry_after > 0 {
                if let Some(t) = token.exceeded_time {
                    if (t.elapsed().as_secs() as i64) > token.retry_after {
                        token.exceeded_time = None;
                        token.retry_after = 0;
                    }
                }
            }
        }
    }

    fn get(&mut self) -> String {
        self.reset_exceeded_tokens();
        if self.current >= self.pool.len() {
            self.current %= self.pool.len();
        }
        let hash = self.pool[self.current].hash.clone();
        self.current += 1;
        hash
    }

    fn set_current_token_exceeded(&mut self, retry_after: i64) {
        if self.current >= self.pool.len() {
            self.current %= self.pool.len();
        }
        if self.pool[self.current].retry_after == 0 {
            self.pool[self.current].exceeded_time = Some(Instant::now());
            self.pool[self.current].retry_after = retry_after;
        }
    }
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "github"
    }
    fn is_default(&self) -> bool {
        false
    }
    fn has_recursive_support(&self) -> bool {
        false
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::RequiredKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let keys: Vec<String> = ctx.keys.iter().filter(|k| !k.is_empty()).cloned().collect();
        if keys.is_empty() {
            ctx.out.skip();
            return;
        }

        let mut tokens = TokenManager::new(keys);
        let search_url = format!(
            "https://api.github.com/search/code?per_page=100&q={}&sort=created&order=asc",
            ctx.domain
        );
        enumerate(&ctx, search_url, &mut tokens).await;
    }
}

async fn enumerate(ctx: &SourceCtx, initial_url: String, tokens: &mut TokenManager) {
    let mut current_url = Some(initial_url);
    while let Some(search_url) = current_url.take() {
        let mut retries = 0usize;
        let (headers, body) = loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }
            let token = tokens.get();
            ctx.out.request();
            let resp = match search_get(&ctx.session, ctx.name(), &search_url, &token).await {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            if resp.status == 403 {
                let remaining = header_i64(&resp.headers, "x-ratelimit-remaining");
                if remaining == 0 {
                    let retry_after = header_i64(&resp.headers, "retry-after");
                    tokens.set_current_token_exceeded(retry_after);
                    if retries + 1 >= tokens.len() {
                        ctx.out
                            .error("github rate limit reached on every token, results may be incomplete")
                            .await;
                        return;
                    }
                    retries += 1;
                    continue;
                }
            }

            if resp.status != 200 {
                let err: anyhow::Error =
                    StatusCodeError { status: resp.status, url: search_url, body: resp.body }.into();
                return ctx.out.fail(&err).await;
            }

            break (resp.headers, resp.body);
        };

        let data: SearchResponse = match serde_json::from_slice(&body) {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&anyhow::Error::new(e).context("could not decode JSON response")).await,
        };

        if let Err(e) = process_items(&ctx.session, ctx.name(), &ctx.out, data.items).await {
            return ctx.out.fail(&e).await;
        }

        if ctx.out.is_closed() || ctx.out.limit_reached() {
            return;
        }

        if let Some(link_val) = headers.get("link").and_then(|v| v.to_str().ok()) {
            if let Some(next_raw) = parse_next_link(link_val) {
                match urlencoding::decode(&next_raw) {
                    Ok(decoded) => current_url = Some(decoded.into_owned()),
                    Err(e) => return ctx.out.fail(&e.into()).await,
                }
            }
        }
    }
}

struct RawResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// Sends a GET request directly via `session.client` so response headers
/// (`X-Ratelimit-Remaining`, `Retry-After`) remain accessible on HTTP 403,
/// which `Session::get` drops into `StatusCodeError`.
async fn search_get(session: &Session, source: &str, url: &str, token: &str) -> Result<RawResponse> {
    let mut headers = HeaderMap::new();
    headers.insert("User-Agent", HeaderValue::from_static("subfinder"));
    headers.insert(
        "Accept",
        HeaderValue::from_static("application/vnd.github.v3.text-match+json"),
    );
    headers.insert("Accept-Language", HeaderValue::from_static("en"));
    headers.insert("Authorization", HeaderValue::from_str(&format!("token {token}"))?);

    session.limiter.wait(source).await;

    let mut resp = session
        .client
        .get(url)
        .headers(headers)
        .send()
        .await
        .with_context(|| format!("request to {url} failed"))?;
    let status = resp.status().as_u16();
    let resp_headers = resp.headers().clone();

    let mut body = Vec::new();
    let max = session.max_response_body_size;
    while let Some(chunk) = resp.chunk().await? {
        if max > 0 && body.len() + chunk.len() > max {
            body.extend_from_slice(&chunk[..max - body.len()]);
            break;
        }
        body.extend_from_slice(&chunk);
    }

    Ok(RawResponse { status, headers: resp_headers, body })
}

async fn process_items(session: &Arc<Session>, name: &'static str, out: &Emitter, items: Vec<Item>) -> Result<()> {
    let futs = items.into_iter().map(|item| {
        let session = session.clone();
        let out = out.clone();
        async move {
            if out.is_closed() || out.limit_reached() {
                return Ok::<(), anyhow::Error>(());
            }
            out.request();
            let raw = raw_url(&item.html_url);
            let resp = session.simple_get(name, &raw).await?;

            for line in resp.text().lines() {
                if out.is_closed() {
                    return Ok(());
                }
                if line.is_empty() {
                    continue;
                }
                for sub in extract_subdomains(&session.extractor, line) {
                    if !out.subdomain(sub).await {
                        return Ok(());
                    }
                }
            }

            for text_match in item.text_matches {
                if out.is_closed() {
                    return Ok(());
                }
                for sub in extract_subdomains(&session.extractor, &text_match.fragment) {
                    if !out.subdomain(sub).await {
                        return Ok(());
                    }
                }
            }

            Ok(())
        }
    });

    for res in join_all(futs).await {
        res?;
    }
    Ok(())
}

fn header_i64(headers: &HeaderMap, name: &str) -> i64 {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

fn parse_next_link(header: &str) -> Option<String> {
    let mut rest = header;
    while let Some(start) = rest.find('<') {
        let after_start = &rest[start + 1..];
        let end = after_start.find('>')?;
        let url = &after_start[..end];
        let after_url = &after_start[end + 1..];

        // Parameters for this link run up to the next `,` (outside quotes) or end.
        let (params, next_rest) = split_link_params(after_url);
        if has_rel_next(params) {
            return Some(url.to_string());
        }
        rest = next_rest;
    }
    None
}

fn split_link_params(s: &str) -> (&str, &str) {
    let mut in_quotes = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return (&s[..i], &s[i + 1..]),
            _ => {}
        }
    }
    (s, "")
}

fn has_rel_next(params: &str) -> bool {
    for part in params.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("rel") {
                let val = v.trim().trim_matches('"');
                if val.split_whitespace().any(|tok| tok.eq_ignore_ascii_case("next")) {
                    return true;
                }
            }
        }
    }
    false
}

fn normalize_content(content: &str) -> String {
    let decoded = urlencoding::decode(content)
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| content.to_string());
    decoded.replace("\\t", " ").replace("\\n", " ")
}

fn extract_subdomains(extractor: &RegexSubdomainExtractor, content: &str) -> Vec<String> {
    extractor
        .extract(&normalize_content(content))
        .into_iter()
        .map(|s| s.trim_start_matches('.').to_string())
        .collect()
}

fn raw_url(html_url: &str) -> String {
    html_url
        .replace("https://github.com/", "https://raw.githubusercontent.com/")
        .replace("/blob/", "/")
}
