//! shodan source, ported from `sources/shodan/shodan.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
struct DnsdbLookupResponse {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    subdomains: Option<Vec<String>>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    more: Option<bool>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "shodan"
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

        let mut page = 1usize;
        loop {
            if ctx.out.limit_reached() || ctx.out.is_closed() {
                return;
            }

            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let url = format!("https://api.shodan.io/dns/domain/{}?key={key}&page={page}", ctx.domain);
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    async move { session.simple_get(name, &url).await }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let parsed: DnsdbLookupResponse = match resp.json() {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            if let Some(err) = parsed.error.filter(|e| !e.is_empty()) {
                return ctx.out.error(err).await;
            }

            let resp_domain = parsed.domain.unwrap_or_default();
            for data in parsed.subdomains.unwrap_or_default() {
                // An empty label is the apex itself and "*" its wildcard record;
                // neither is a subdomain.
                if data.is_empty() || data == "*" {
                    continue;
                }
                let value = format!("{data}.{resp_domain}");
                if !ctx.out.subdomain(value).await {
                    return;
                }
            }

            if !parsed.more.unwrap_or(false) {
                break;
            }
            page += 1;
        }
    }
}
