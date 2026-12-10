//! virustotal source, ported from `sources/virustotal/virustotal.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VtResponse {
    data: Option<Vec<VtObject>>,
    meta: Option<VtMeta>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VtObject {
    id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VtMeta {
    cursor: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "virustotal"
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

        let mut cursor = String::new();
        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let mut url = format!("https://www.virustotal.com/api/v3/domains/{}/subdomains?limit=40", ctx.domain);
            if !cursor.is_empty() {
                url.push_str(&format!("&cursor={cursor}"));
            }

            let name = ctx.name();
            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let url = url.clone();
                    async move { session.get(name, &url, "", &[("x-apikey", &key)]).await }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    // Surface an actionable message on HTTP 429 while preserving StatusCodeError in the chain.
                    if e.downcast_ref::<StatusCodeError>().is_some_and(|s| s.status == 429) {
                        let wrapped = e.context(format!(
                            "virustotal quota exhausted (HTTP 429); some subdomains for {} may be missing",
                            ctx.domain
                        ));
                        return ctx.out.fail(&wrapped).await;
                    }
                    return ctx.out.fail(&e).await;
                }
            };

            let data: VtResponse = match resp.json() {
                Ok(d) => d,
                Err(e) => return ctx.out.fail(&e).await,
            };

            for item in data.data.unwrap_or_default() {
                let id = item.id.unwrap_or_default();
                if !ctx.out.subdomain(id).await {
                    return;
                }
            }

            cursor = data.meta.and_then(|m| m.cursor).unwrap_or_default();
            if cursor.is_empty() {
                break;
            }
        }
    }
}
