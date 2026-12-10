//! alienvault source, ported from `sources/alienvault/alienvault.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AlienvaultResponse {
    detail: String,
    error: String,
    passive_dns: Option<Vec<PassiveDnsRecord>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PassiveDnsRecord {
    hostname: String,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "alienvault"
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

        let url = format!("https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move {
                    let auth = format!("Bearer {key}");
                    session.get(name, &url, "", &[("Authorization", &auth)]).await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                // A rejected request carries its reason, such as an authentication hint, only in the body.
                if let Some(sce) = e.downcast_ref::<StatusCodeError>() {
                    if let Ok(parsed) = serde_json::from_slice::<AlienvaultResponse>(&sce.body) {
                        if !parsed.detail.is_empty() {
                            return ctx.out.fail(&e.context(parsed.detail)).await;
                        }
                    }
                }
                return ctx.out.fail(&e).await;
            }
        };

        let data: AlienvaultResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        if !data.error.is_empty() {
            return ctx.out.error(format!("{}, {}", data.detail, data.error)).await;
        }

        for record in data.passive_dns.unwrap_or_default() {
            if !ctx.out.subdomain(record.hostname).await {
                return;
            }
        }
    }
}
