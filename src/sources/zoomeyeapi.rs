//! zoomeyeapi source, ported from `sources/zoomeyeapi/zoomeyeapi.go`.

use async_trait::async_trait;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, create_multipart_keys};

const PAGE_SIZE: usize = 1000;

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct SearchRequest<'a> {
    qbase64: &'a str,
    page: usize,
    pagesize: usize,
    fields: &'a str,
    sub_type: &'a str,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ZoomeyeResults {
    code: i64,
    total: usize,
    data: Option<Vec<ZoomeyeEntry>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ZoomeyeEntry {
    domain: Option<String>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "zoomeyeapi"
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
        let ring = KeyRing::new(create_multipart_keys(&ctx.keys));
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        // Search web assets explicitly; the v2 API defaults to IPv4 assets.
        let quoted_domain = serde_json::to_string(&ctx.domain).unwrap_or_else(|_| format!("\"{}\"", ctx.domain));
        let query = base64::engine::general_purpose::STANDARD.encode(format!("domain={quoted_domain}"));

        for current_page in 1usize.. {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let req_body = SearchRequest {
                qbase64: &query,
                page: current_page,
                pagesize: PAGE_SIZE,
                fields: "domain",
                sub_type: "web",
            };
            let body_bytes = match serde_json::to_vec(&req_body) {
                Ok(b) => b,
                Err(e) => {
                    ctx.out.error(format!("encode ZoomEye search request: {e}")).await;
                    return;
                }
            };

            let name = ctx.name();
            let resp = ring
                .run(|(host, key): (String, String)| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let payload = body_bytes.clone();
                    async move {
                        let url = format!("https://api.{host}/v2/search");
                        session
                            .post(
                                name,
                                &url,
                                "",
                                &[
                                    ("API-KEY", &key),
                                    ("Accept", "application/json"),
                                    ("Content-Type", "application/json"),
                                ],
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

            let res: ZoomeyeResults = match resp.json() {
                Ok(d) => d,
                Err(e) => {
                    ctx.out.error(format!("decode ZoomEye search response: {e}")).await;
                    return;
                }
            };

            if res.code != 60000 {
                ctx.out.error(format!("ZoomEye search failed with code {}", res.code)).await;
                return;
            }

            let entries = res.data.unwrap_or_default();
            let empty_entries = entries.is_empty();
            for entry in entries {
                let domain = entry.domain.unwrap_or_default();
                if domain.is_empty() {
                    continue;
                }
                if !ctx.out.subdomain(domain).await {
                    return;
                }
            }

            if empty_entries || res.total == 0 || current_page >= (res.total - 1) / PAGE_SIZE + 1 {
                return;
            }
        }
    }
}
