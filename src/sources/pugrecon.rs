//! pugrecon source, ported from `sources/pugrecon/pugrecon.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct PugreconRequest<'a> {
    domain_name: &'a str,
}

#[derive(Deserialize, Default)]
struct PugreconResult {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize, Default)]
struct PugreconApiResponse {
    #[serde(default)]
    results: Option<Vec<PugreconResult>>,
    #[serde(default)]
    message: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "pugrecon"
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
        let ring = KeyRing::new(ctx.keys.clone());
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let body = match serde_json::to_vec(&PugreconRequest { domain_name: &ctx.domain }) {
            Ok(b) => b,
            Err(e) => return ctx.out.error(format!("failed to marshal request body: {e}")).await,
        };

        let api_url = "https://pugrecon.com/api/v1/domains";
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let body = body.clone();
                async move {
                    let auth = format!("Bearer {key}");
                    let headers = [
                        ("Authorization", auth.as_str()),
                        ("Content-Type", "application/json"),
                        ("Accept", "application/json"),
                    ];
                    session.post(name, api_url, "", &headers, body).await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                if let Some(sc) = e.downcast_ref::<StatusCodeError>()
                    && let Ok(api_resp) = serde_json::from_slice::<PugreconApiResponse>(&sc.body)
                    && let Some(msg) = api_resp.message.filter(|m| !m.is_empty())
                {
                    ctx.out.error(format!("received status code {}: {msg}", sc.status)).await;
                    return;
                }
                return ctx.out.fail(&e).await;
            }
        };

        let parsed: PugreconApiResponse = match resp.json() {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for item in parsed.results.unwrap_or_default() {
            if let Some(name) = item.name
                && !ctx.out.subdomain(name).await
            {
                return;
            }
        }
    }
}
