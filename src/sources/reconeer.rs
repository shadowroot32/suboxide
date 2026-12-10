//! reconeer source, ported from `sources/reconeer/reconeer.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
struct ReconeerResponse {
    #[serde(default)]
    subdomains: Option<Vec<ReconeerSubdomain>>,
}

#[derive(Deserialize, Default)]
struct ReconeerSubdomain {
    #[serde(default)]
    subdomain: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "reconeer"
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

        let api_url = format!("https://www.reconeer.com/api/domain/{}", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let api_url = api_url.clone();
                async move {
                    let headers = [("Accept", "application/json"), ("X-API-KEY", key.as_str())];
                    session.get(name, &api_url, "", &headers).await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let parsed: ReconeerResponse = match resp.json() {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for item in parsed.subdomains.unwrap_or_default() {
            if let Some(sub) = item.subdomain
                && !ctx.out.subdomain(sub).await
            {
                return;
            }
        }
    }
}
