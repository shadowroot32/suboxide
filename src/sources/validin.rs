//! validin source, ported from `sources/validin/validin.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

/// Largest page the API accepts; plans cap lower and the endpoint has no pagination.
const MAX_LIMIT: usize = 20000;

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ValidinResponse {
    records: Option<ValidinRecords>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ValidinRecords {
    subdomains: Option<Vec<ValidinSubdomain>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ValidinSubdomain {
    value: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "validin"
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

        let max_results = ctx.out.max_results();
        let limit = if max_results > 0 && max_results < MAX_LIMIT {
            max_results
        } else {
            MAX_LIMIT
        };
        let search_url = format!(
            "https://app.validin.com/api/axon/domain/subdomains/{}?wildcard=true&limit={limit}",
            ctx.domain
        );

        let name = ctx.name();
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let url = search_url.clone();
                async move {
                    let auth = format!("Bearer {key}");
                    session.get(name, &url, "", &[("Authorization", &auth)]).await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: ValidinResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let subdomains = data.records.and_then(|r| r.subdomains).unwrap_or_default();
        for record in subdomains {
            let value = record.value.unwrap_or_default();
            if !ctx.out.subdomain(value).await {
                return;
            }
        }
    }
}
