//! windvane source, ported from `sources/windvane/windvane.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

const API_URL: &str = "https://windvane.lichoin.com/trpc.backendhub.public.WindvaneService/ListSubDomain";
const PAGE_COUNT: usize = 1000;

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct RequestBody<'a> {
    domain: &'a str,
    page_request: PageRequest,
}

#[derive(Serialize)]
struct PageRequest {
    page: usize,
    count: usize,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WindvaneResponse {
    code: i64,
    msg: Option<String>,
    data: Option<WindvaneData>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct WindvaneData {
    list: Option<Vec<DomainEntry>>,
    page_response: Option<PageInfo>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DomainEntry {
    domain: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PageInfo {
    total: Option<String>,
    count: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "windvane"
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

        let mut page = 1usize;
        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let req_body = RequestBody {
                domain: &ctx.domain,
                page_request: PageRequest {
                    page,
                    count: PAGE_COUNT,
                },
            };
            let body_bytes = match serde_json::to_vec(&req_body) {
                Ok(b) => b,
                Err(e) => return ctx.out.fail(&e.into()).await,
            };

            let name = ctx.name();
            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let payload = body_bytes.clone();
                    async move {
                        session
                            .post(
                                name,
                                API_URL,
                                "",
                                &[("Content-Type", "application/json"), ("X-Api-Key", &key)],
                                payload,
                            )
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let parsed: WindvaneResponse = match resp.json() {
                Ok(d) => d,
                Err(e) => return ctx.out.fail(&e).await,
            };

            // The API reports failures with HTTP 200 and a non-zero code.
            if parsed.code != 0 {
                let msg = parsed.msg.unwrap_or_default();
                return ctx.out.error(format!("api error code {}: {msg}", parsed.code)).await;
            }

            let payload = parsed.data.unwrap_or_default();
            for record in payload.list.unwrap_or_default() {
                let value = record.domain.unwrap_or_default();
                if !ctx.out.subdomain(value).await {
                    return;
                }
            }

            let page_info = payload.page_response.unwrap_or_default();
            let Ok(total_records) = page_info.total.unwrap_or_default().parse::<usize>() else {
                break;
            };
            let Ok(records_per_page) = page_info.count.unwrap_or_default().parse::<usize>() else {
                break;
            };

            if page.saturating_mul(records_per_page) >= total_records {
                break;
            }

            page += 1;
        }
    }
}
