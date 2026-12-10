//! crtsh source, ported from `sources/crtsh/crtsh.go`.
//! Uses the HTTP JSON endpoint (`https://crt.sh/?q=%25.<domain>&output=json`);
//! direct PostgreSQL queries are omitted because no postgres client crate is available.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, Source, SourceCtx};

#[derive(Deserialize)]
struct CrtShEntry {
    #[serde(default)]
    name_value: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "crtsh"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        true
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::NoKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let url = format!("https://crt.sh/?q=%25.{}&output=json", ctx.domain);
        ctx.out.request();
        let resp = match ctx.session.simple_get(ctx.name(), &url).await {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let entries: Vec<CrtShEntry> = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for entry in entries {
            for line in entry.name_value.split('\n') {
                for value in ctx.session.extractor.extract(line) {
                    if !value.is_empty() && !ctx.out.subdomain(value).await {
                        return;
                    }
                }
            }
        }
    }
}
