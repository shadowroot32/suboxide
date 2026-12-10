//! onyphe source, ported from `sources/onyphe/onyphe.go`.

use async_trait::async_trait;
use serde::{Deserialize, Deserializer};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

fn de_flex_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::Number(n)) => Ok(n.as_i64().unwrap_or(0)),
        Some(serde_json::Value::String(s)) => Ok(s.trim().parse::<i64>().unwrap_or(0)),
        _ => Ok(0),
    }
}

fn de_string_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::Array(arr)) => Ok(arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()),
        Some(serde_json::Value::String(s)) => Ok(vec![s]),
        _ => Ok(Vec::new()),
    }
}

fn de_string_or_first<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::String(s)) => Ok(s),
        Some(serde_json::Value::Array(arr)) => Ok(arr
            .into_iter()
            .find_map(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()),
        _ => Ok(String::new()),
    }
}

#[derive(Deserialize, Default)]
struct OnypheResult {
    #[serde(default, deserialize_with = "de_string_or_vec")]
    subdomains: Vec<String>,
    #[serde(default, deserialize_with = "de_string_or_first")]
    hostname: String,
    #[serde(default, deserialize_with = "de_string_or_first")]
    forward: String,
    #[serde(default, deserialize_with = "de_string_or_first")]
    reverse: String,
    #[serde(default, deserialize_with = "de_string_or_first")]
    #[allow(dead_code)]
    host: String,
    #[serde(default, deserialize_with = "de_string_or_first")]
    #[allow(dead_code)]
    domain: String,
}

#[derive(Deserialize, Default)]
struct OnypheResponse {
    #[serde(default)]
    #[allow(dead_code)]
    error: i64,
    #[serde(default)]
    results: Vec<OnypheResult>,
    #[serde(default, deserialize_with = "de_flex_i64")]
    #[allow(dead_code)]
    page: i64,
    #[serde(default, deserialize_with = "de_flex_i64")]
    #[allow(dead_code)]
    page_size: i64,
    #[serde(default, deserialize_with = "de_flex_i64")]
    #[allow(dead_code)]
    total: i64,
    #[serde(default, deserialize_with = "de_flex_i64")]
    max_page: i64,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "onyphe"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        false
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

        let mut page = 1i64;
        let page_size = 1000i64;
        let query = urlencoding::encode(&format!("category:resolver domain:{}", ctx.domain)).into_owned();

        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }
            let url = format!(
                "https://www.onyphe.io/api/v2/search/?q={query}&page={page}&size={page_size}"
            );
            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    let url = url.clone();
                    async move {
                        let auth = format!("bearer {key}");
                        session
                            .get(
                                name,
                                &url,
                                "",
                                &[("Content-Type", "application/json"), ("Authorization", &auth)],
                            )
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let parsed: OnypheResponse = match resp.json() {
                Ok(p) => p,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let results_empty = parsed.results.is_empty();
            for record in parsed.results {
                for sub in record.subdomains {
                    if !sub.is_empty() && !ctx.out.subdomain(sub).await {
                        return;
                    }
                }
                for host in [record.hostname, record.forward, record.reverse] {
                    if !host.is_empty() && !ctx.out.subdomain(host).await {
                        return;
                    }
                }
            }

            if results_empty || page >= parsed.max_page {
                break;
            }
            page += 1;
        }
    }
}
