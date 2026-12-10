//! profundis source, ported from `sources/profundis/profundis.go`.

use async_trait::async_trait;
use serde::Serialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct ProfundisRequest<'a> {
    domain: &'a str,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "profundis"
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

        let body = match serde_json::to_vec(&ProfundisRequest { domain: &ctx.domain }) {
            Ok(b) => b,
            Err(e) => return ctx.out.fail(&e.into()).await,
        };

        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let body = body.clone();
                async move {
                    let headers = [
                        ("Content-Type", "application/json"),
                        ("X-API-KEY", key.as_str()),
                        ("Accept", "text/event-stream"),
                    ];
                    session
                        .post(name, "https://api.profundis.io/api/v2/common/data/subdomains", "", &headers, body)
                        .await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for line in resp.text().lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !ctx.out.subdomain(line).await {
                return;
            }
        }
    }
}
