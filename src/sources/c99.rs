//! c99 source, ported from `sources/c99/c99.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DnsdbLookupResponse {
    #[allow(dead_code)]
    success: bool,
    subdomains: Option<Vec<SubdomainEntry>>,
    error: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SubdomainEntry {
    subdomain: String,
    #[allow(dead_code)]
    ip: String,
    #[allow(dead_code)]
    cloudflare: bool,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "c99"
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

        let domain = ctx.domain.clone();
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = format!("https://api.c99.nl/subdomainfinder?key={key}&domain={domain}&json");
                async move { session.simple_get(name, &url).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: DnsdbLookupResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        if !data.error.is_empty() {
            return ctx.out.error(data.error).await;
        }

        for entry in data.subdomains.unwrap_or_default() {
            if !entry.subdomain.starts_with('.') && !ctx.out.subdomain(entry.subdomain).await {
                return;
            }
        }
    }
}
