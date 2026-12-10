//! threatbook source, ported from `sources/threatbook/threatbook.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ThreatBookResponse {
    response_code: i64,
    verbose_msg: Option<String>,
    data: Option<ThreatBookData>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ThreatBookData {
    sub_domains: Option<ThreatBookSubDomains>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ThreatBookSubDomains {
    total: Option<String>,
    data: Option<Vec<String>>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "threatbook"
    }
    fn is_default(&self) -> bool {
        false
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
                    "https://api.threatbook.cn/v3/domain/sub_domains?apikey={}&resource={}",
                    urlencoding::encode(&key),
                    urlencoding::encode(&domain)
                );
                ctx.out.request();
                let session = ctx.session.clone();
                async move { session.simple_get(name, &url).await }
            })
            .await;

        // ThreatBook may report API errors in the JSON body on non-200 responses.
        let body = match resp {
            Ok(r) => r.body,
            Err(e) => match e.downcast_ref::<StatusCodeError>() {
                Some(sce) => sce.body.clone(),
                None => return ctx.out.fail(&e).await,
            },
        };

        let parsed: ThreatBookResponse = match serde_json::from_slice(&body) {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e.into()).await,
        };

        if parsed.response_code != 0 {
            let msg = parsed.verbose_msg.unwrap_or_default();
            return ctx.out.error(format!("code {}, {msg}", parsed.response_code)).await;
        }

        let sub_domains = parsed.data.and_then(|d| d.sub_domains).unwrap_or_default();
        let total_str = sub_domains.total.unwrap_or_default();
        let total: i64 = match total_str.parse() {
            Ok(t) => t,
            Err(e) => return ctx.out.fail(&e.into()).await,
        };

        if total > 0 {
            for subdomain in sub_domains.data.unwrap_or_default() {
                if !ctx.out.subdomain(subdomain).await {
                    return;
                }
            }
        }
    }
}
