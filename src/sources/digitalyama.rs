//! digitalyama source, ported from `sources/digitalyama/digitalyama.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct DigitalYamaResponse {
    #[serde(default)]
    subdomains: Vec<String>,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "digitalyama"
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

        let search_url = format!("https://api.digitalyama.com/subdomain_finder?domain={}", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = search_url.clone();
                async move { session.get(name, &url, "", &[("x-api-key", key.as_str())]).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let response: DigitalYamaResponse = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for subdomain in response.subdomains {
            if !ctx.out.subdomain(subdomain).await {
                return;
            }
        }
    }
}
