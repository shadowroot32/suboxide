//! dnsdumpster source, ported from `sources/dnsdumpster/dnsdumpster.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct DnsRecord {
    #[serde(default)]
    host: String,
}

#[derive(Deserialize, Default)]
struct DnsDumpsterResponse {
    #[serde(default)]
    a: Vec<DnsRecord>,
    #[serde(default)]
    ns: Vec<DnsRecord>,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "dnsdumpster"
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

        let url = format!("https://api.dnsdumpster.com/domain/{}", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move { session.get(name, &url, "", &[("X-API-Key", key.as_str())]).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let response: DnsDumpsterResponse = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for record in response.a.into_iter().chain(response.ns) {
            if !ctx.out.subdomain(record.host).await {
                return;
            }
        }
    }
}
