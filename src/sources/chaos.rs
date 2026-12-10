//! chaos source, ported from `sources/chaos/chaos.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

const BASE_URL: &str = "https://dns.projectdiscovery.io/dns";

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize)]
struct ChaosResponse {
    subdomains: Vec<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "chaos"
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

        let url = format!("{BASE_URL}/{}/subdomains", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move {
                    session
                        .get(name, &url, "", &[("Authorization", &key), ("Accept", "application/json")])
                        .await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: ChaosResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for subdomain in data.subdomains {
            if !ctx.out.subdomain(format!("{subdomain}.{}", ctx.domain)).await {
                return;
            }
        }
    }
}
