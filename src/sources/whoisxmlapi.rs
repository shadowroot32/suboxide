//! whoisxmlapi source, ported from `sources/whoisxmlapi/whoisxmlapi.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WhoisXmlResponse {
    result: Option<WhoisXmlResult>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WhoisXmlResult {
    records: Option<Vec<WhoisXmlRecord>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WhoisXmlRecord {
    domain: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "whoisxmlapi"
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
        let name = ctx.name();
        let resp = ring
            .run(|key: String| {
                let url = format!(
                    "https://subdomains.whoisxmlapi.com/api/v1?apiKey={}&domainName={}",
                    urlencoding::encode(&key),
                    urlencoding::encode(&domain)
                );
                ctx.out.request();
                let session = ctx.session.clone();
                async move { session.simple_get(name, &url).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: WhoisXmlResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let records = data.result.and_then(|r| r.records).unwrap_or_default();
        for record in records {
            let value = record.domain.unwrap_or_default();
            if !ctx.out.subdomain(value).await {
                return;
            }
        }
    }
}
