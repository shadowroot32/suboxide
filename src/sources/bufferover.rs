//! bufferover source, ported from `sources/bufferover/bufferover.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Meta {
    #[serde(rename = "Errors")]
    errors: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BufferoverResponse {
    #[serde(rename = "Meta")]
    meta: Meta,
    #[serde(rename = "FDNS_A")]
    fdns_a: Option<Vec<String>>,
    #[serde(rename = "RDNS")]
    rdns: Option<Vec<String>>,
    #[serde(rename = "Results")]
    results: Option<Vec<String>>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "bufferover"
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

        let url = format!("https://tls.bufferover.run/dns?q=.{}", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move { session.get(name, &url, "", &[("x-api-key", &key)]).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: BufferoverResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let meta_errors = data.meta.errors.unwrap_or_default();
        if !meta_errors.is_empty() {
            return ctx.out.error(meta_errors.join(", ")).await;
        }

        let fdns_a = data.fdns_a.unwrap_or_default();
        let rdns = data.rdns.unwrap_or_default();
        let results = data.results.unwrap_or_default();

        let mut subdomains = Vec::new();
        if !fdns_a.is_empty() {
            subdomains.extend(fdns_a);
            subdomains.extend(rdns);
        } else if !results.is_empty() {
            subdomains = results;
        }

        for subdomain in subdomains {
            for value in ctx.session.extractor.extract(&subdomain) {
                if !ctx.out.subdomain(value).await {
                    return;
                }
            }
        }
    }
}
