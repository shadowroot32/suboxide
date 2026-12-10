//! fofa source, ported from `sources/fofa/fofa.go`.

use std::sync::LazyLock;

use async_trait::async_trait;
use base64::Engine;
use regex::Regex;
use serde::Deserialize;

use crate::subscraping::{create_multipart_keys, KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

static PORT_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r":\d+$").unwrap());

#[derive(Deserialize, Default)]
struct FofaResponse {
    #[serde(default)]
    error: bool,
    #[serde(default)]
    errmsg: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    results: Vec<String>,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "fofa"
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
        let keys: Vec<(String, String)> = create_multipart_keys(&ctx.keys)
            .into_iter()
            .filter(|(u, s)| !u.is_empty() && !s.is_empty())
            .collect();
        let ring = KeyRing::new(keys);
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let qbase64 = base64::engine::general_purpose::STANDARD.encode(format!("domain=\"{}\"", ctx.domain));
        let resp = ring
            .run(|(username, secret): (String, String)| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = format!(
                    "https://fofa.info/api/v1/search/all?full=true&fields=host&page=1&size=10000&email={username}&key={secret}&qbase64={qbase64}"
                );
                async move { session.simple_get(name, &url).await }
            })
            .await;

        let response: FofaResponse = match resp {
            Ok(r) => match r.json() {
                Ok(v) => v,
                Err(e) => return ctx.out.fail(&e).await,
            },
            Err(e) => {
                if let Some(sce) = e.downcast_ref::<StatusCodeError>()
                    && let Ok(parsed) = serde_json::from_slice::<FofaResponse>(&sce.body)
                    && parsed.error
                {
                    return ctx.out.error(&parsed.errmsg).await;
                }
                return ctx.out.fail(&e).await;
            }
        };

        if response.error {
            return ctx.out.error(&response.errmsg).await;
        }

        if response.size > 0 {
            for mut subdomain in response.results {
                let lower = subdomain.to_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    if let Some(pos) = subdomain.find("//") {
                        subdomain = subdomain[pos + 2..].to_string();
                    }
                }
                let subdomain = PORT_SUFFIX_RE.replace(&subdomain, "").into_owned();
                if !ctx.out.subdomain(subdomain).await {
                    return;
                }
            }
        }
    }
}
