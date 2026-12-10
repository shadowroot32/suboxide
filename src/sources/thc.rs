//! thc source, ported from `sources/thc/thc.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, Source, SourceCtx};

const API_URL: &str = "https://ip.thc.org/api/v1/lookup/subdomains";
const PAGE_LIMIT: usize = 1000;

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct RequestBody<'a> {
    domain: &'a str,
    page_state: &'a str,
    limit: usize,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ThcResponse {
    domains: Option<Vec<DomainRecord>>,
    next_page_state: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DomainRecord {
    domain: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "thc"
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
        let mut page_state = String::new();

        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let req_body = RequestBody {
                domain: &ctx.domain,
                page_state: &page_state,
                limit: PAGE_LIMIT,
            };
            let body_bytes = match serde_json::to_vec(&req_body) {
                Ok(b) => b,
                Err(e) => return ctx.out.fail(&e.into()).await,
            };

            ctx.out.request();
            let resp = match ctx
                .session
                .post(ctx.name(), API_URL, "", &[("Content-Type", "application/json")], body_bytes)
                .await
            {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let data: ThcResponse = match resp.json() {
                Ok(d) => d,
                Err(e) => return ctx.out.fail(&e).await,
            };

            for record in data.domains.unwrap_or_default() {
                let value = record.domain.unwrap_or_default();
                if !ctx.out.subdomain(value).await {
                    return;
                }
            }

            page_state = data.next_page_state.unwrap_or_default();
            if page_state.is_empty() {
                break;
            }
        }
    }
}
