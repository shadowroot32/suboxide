//! bevigil source, ported from `sources/bevigil/bevigil.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BevigilResponse {
    #[allow(dead_code)]
    domain: String,
    subdomains: Option<Vec<String>>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "bevigil"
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

        let url = format!("https://osint.bevigil.com/api/{}/subdomains/", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move {
                    session
                        .get(name, &url, "", &[("X-Access-Token", &key), ("User-Agent", "subfinder")])
                        .await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: BevigilResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for subdomain in data.subdomains.unwrap_or_default() {
            if !ctx.out.subdomain(subdomain).await {
                return;
            }
        }
    }
}
