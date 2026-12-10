//! anubis source, ported from `sources/anubis/anubis.go`.

use async_trait::async_trait;

use crate::subscraping::{KeyRequirement, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "anubis"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        false
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::NoKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let url = format!("https://anubisdb.com/anubis/subdomains/{}", ctx.domain);
        ctx.out.request();
        let resp = match ctx.session.simple_get(ctx.name(), &url).await {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let subdomains: Option<Vec<String>> = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for record in subdomains.unwrap_or_default() {
            if !ctx.out.subdomain(record).await {
                return;
            }
        }
    }
}
