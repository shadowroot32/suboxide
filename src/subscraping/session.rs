//! HTTP session shared by the sources of one enumeration, ported from
//! `pkg/subscraping/agent.go`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rand::seq::IndexedRandom;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde::de::DeserializeOwned;

use super::extractor::RegexSubdomainExtractor;
use super::ratelimit::RateLimiter;

/// Returned for every non-200 response. The body is kept so a source can
/// still inspect it, and so key checks can classify the failure.
#[derive(Debug, Clone)]
pub struct StatusCodeError {
    pub status: u16,
    pub url: String,
    pub body: Vec<u8>,
}

impl std::fmt::Display for StatusCodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unexpected status code {} received from {}", self.status, self.url)
    }
}

impl std::error::Error for StatusCodeError {}

/// A fully read HTTP response (bounded by `-response-size-read`).
#[derive(Debug, Clone)]
pub struct Response {
    #[allow(dead_code)]
    pub status: u16,
    #[allow(dead_code)]
    pub url: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).context("could not decode JSON response")
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
    }
}

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
];

fn random_user_agent() -> &'static str {
    USER_AGENTS.choose(&mut rand::rng()).copied().unwrap_or(USER_AGENTS[0])
}

/// Per-domain session: HTTP client, limiter, extractor and run limits.
pub struct Session {
    pub client: reqwest::Client,
    pub extractor: RegexSubdomainExtractor,
    pub limiter: Arc<RateLimiter>,
    #[allow(dead_code)]
    pub timeout: u64,
    #[allow(dead_code)]
    pub max_results: usize,
    pub max_response_body_size: usize,
}

impl Session {
    pub fn new(
        domain: &str,
        proxy: &str,
        limiter: Arc<RateLimiter>,
        timeout: u64,
        max_results: usize,
        max_response_body_size: usize,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .pool_max_idle_per_host(100)
            .pool_idle_timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(timeout))
            .timeout(Duration::from_secs(timeout))
            .min_tls_version(reqwest::tls::Version::TLS_1_2);
        if !proxy.is_empty() {
            match reqwest::Proxy::all(proxy) {
                Ok(p) => builder = builder.proxy(p),
                Err(e) => crate::logger::warning(&format!("Invalid proxy provided: {proxy} ({e})")),
            }
        }
        let client = builder.build().context("could not build HTTP client")?;
        Ok(Self {
            client,
            extractor: RegexSubdomainExtractor::new(domain)?,
            limiter,
            timeout,
            max_results,
            max_response_body_size,
        })
    }

    pub async fn get(&self, source: &str, url: &str, cookies: &str, headers: &[(&str, &str)]) -> Result<Response> {
        self.request(Method::GET, source, url, cookies, headers, None, None).await
    }

    pub async fn simple_get(&self, source: &str, url: &str) -> Result<Response> {
        self.request(Method::GET, source, url, "", &[], None, None).await
    }

    pub async fn post(
        &self,
        source: &str,
        url: &str,
        cookies: &str,
        headers: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> Result<Response> {
        self.request(Method::POST, source, url, cookies, headers, Some(body.into()), None).await
    }

    pub async fn simple_post(&self, source: &str, url: &str, content_type: &str, body: impl Into<Vec<u8>>) -> Result<Response> {
        self.request(Method::POST, source, url, "", &[("Content-Type", content_type)], Some(body.into()), None)
            .await
    }

    /// Generic request. Default headers mirror the Go session: a random
    /// User-Agent, `Accept: */*` and `Accept-Language: en`. Waits on the
    /// source's rate limit before sending; non-200 responses become a
    /// [`StatusCodeError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: Method,
        source: &str,
        url: &str,
        cookies: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        basic_auth: Option<(&str, &str)>,
    ) -> Result<Response> {
        let mut map = HeaderMap::new();
        map.insert("User-Agent", HeaderValue::from_static(random_user_agent()));
        map.insert("Accept", HeaderValue::from_static("*/*"));
        map.insert("Accept-Language", HeaderValue::from_static("en"));
        if !cookies.is_empty() {
            map.insert("Cookie", HeaderValue::from_str(cookies)?);
        }
        for (k, v) in headers {
            map.insert(HeaderName::from_bytes(k.as_bytes())?, HeaderValue::from_str(v)?);
        }

        let mut req = self.client.request(method, url).headers(map);
        if let Some((user, pass)) = basic_auth {
            if !user.is_empty() || !pass.is_empty() {
                req = req.basic_auth(user, Some(pass));
            }
        }
        if let Some(b) = body {
            req = req.body(b);
        }

        self.limiter.wait(source).await;

        let resp = req.send().await.with_context(|| format!("request to {} failed", redact(url)))?;
        let status = resp.status().as_u16();
        let final_url = resp.url().to_string();
        let headers = resp.headers().clone();
        let body = read_limited(resp, self.max_response_body_size).await?;

        if status != 200 {
            let shown = urlencoding::decode(url).map(|s| s.into_owned()).unwrap_or_else(|_| url.to_string());
            crate::logger::debug(&format!(
                "Response for failed request against {}:\n{}",
                shown,
                String::from_utf8_lossy(&body)
            ));
            return Err(StatusCodeError { status, url: shown, body }.into());
        }
        Ok(Response { status, url: final_url, headers, body })
    }
}

/// Reads at most `max` bytes (0 = unlimited), like Go's `LimitResponseBody`.
async fn read_limited(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if max > 0 && out.len() + chunk.len() > max {
            out.extend_from_slice(&chunk[..max - out.len()]);
            break;
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Hides obvious credentials from error messages.
fn redact(url: &str) -> String {
    let re = regex::Regex::new(r"(?i)((?:api_?key|key|token|apikey|secret)=)[^&]+").unwrap();
    re.replace_all(url, "${1}***").into_owned()
}
