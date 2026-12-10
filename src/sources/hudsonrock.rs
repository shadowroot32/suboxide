//! hudsonrock source, ported from `sources/hudsonrock/hudsonrock.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct UrlEntry {
    #[serde(default)]
    url: String,
}

#[derive(Deserialize, Default)]
struct HudsonrockData {
    #[serde(default)]
    employees_urls: Vec<UrlEntry>,
    #[serde(default)]
    clients_urls: Vec<UrlEntry>,
}

#[derive(Deserialize, Default)]
struct HudsonrockResponse {
    #[serde(default)]
    data: HudsonrockData,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "hudsonrock"
    }
    fn is_default(&self) -> bool {
        false
    }
    fn has_recursive_support(&self) -> bool {
        false
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::NoKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let url = format!(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain={}",
            ctx.domain
        );
        ctx.out.request();
        let resp = match ctx.session.simple_get(ctx.name(), &url).await {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let parsed: HudsonrockResponse = match resp.json() {
            Ok(p) => p,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for record in parsed.data.employees_urls.into_iter().chain(parsed.data.clients_urls) {
            for sub in ctx.session.extractor.extract(&record.url) {
                if !ctx.out.subdomain(sub).await {
                    return;
                }
            }
        }
    }
}
