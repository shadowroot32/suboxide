//! leakix source, ported from `sources/leakix/leakix.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct SubResponse {
    #[serde(default)]
    subdomain: String,
    #[serde(default)]
    #[allow(dead_code)]
    distinct_ips: i64,
    #[serde(default)]
    #[allow(dead_code)]
    last_seen: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "leakix"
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

        let url = format!("https://leakix.net/api/subdomains/{}", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move {
                    session
                        .get(name, &url, "", &[("accept", "application/json"), ("api-key", &key)])
                        .await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let subdomains: Vec<SubResponse> = match resp.json() {
            Ok(p) => p,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for item in subdomains {
            if !ctx.out.subdomain(item.subdomain).await {
                return;
            }
        }
    }
}
