//! fullhunt source, ported from `sources/fullhunt/fullhunt.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct FullHuntResponse {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    message: String,
    #[serde(default)]
    #[allow(dead_code)]
    status: i64,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "fullhunt"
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

        let url = format!("https://fullhunt.io/api/v1/domain/{}/subdomains", ctx.domain);
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = url.clone();
                async move { session.get(name, &url, "", &[("X-API-KEY", &key)]).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let parsed: FullHuntResponse = match resp.json() {
            Ok(p) => p,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for host in parsed.hosts {
            if !ctx.out.subdomain(host).await {
                return;
            }
        }
    }
}
