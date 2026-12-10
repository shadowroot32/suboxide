//! chinaz source, ported from `sources/chinaz/chinaz.go`.

use async_trait::async_trait;
use serde_json::Value;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "chinaz"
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
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = format!("https://apidatav2.chinaz.com/single/alexa?key={key}&domain={domain}");
                async move { session.simple_get(name, &url).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let body: Value = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let Some(list) = body
            .get("Result")
            .and_then(|r| r.get("ContributingSubdomainList"))
            .and_then(|l| l.as_array())
        else {
            return ctx
                .out
                .error("chinaz: unexpected response shape, missing Result.ContributingSubdomainList")
                .await;
        };

        for item in list {
            let subdomain = match item.get("DataUrl") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => String::new(),
                Some(other) => other.to_string(),
            };
            if !ctx.out.subdomain(subdomain).await {
                return;
            }
        }
    }
}
