//! quake source, ported from `sources/quake/quake.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

const PAGE_SIZE: usize = 500;

#[derive(Serialize)]
struct QuakeRequest {
    query: String,
    include: [&'static str; 1],
    latest: bool,
    size: usize,
    start: usize,
}

#[derive(Deserialize, Default)]
struct QuakeResults {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    data: Option<Vec<QuakeData>>,
    #[serde(default)]
    meta: Option<QuakeMeta>,
}

#[derive(Deserialize, Default)]
struct QuakeData {
    #[serde(default)]
    service: Option<QuakeService>,
}

#[derive(Deserialize, Default)]
struct QuakeService {
    #[serde(default)]
    http: Option<QuakeHttp>,
}

#[derive(Deserialize, Default)]
struct QuakeHttp {
    #[serde(default)]
    host: Option<String>,
}

#[derive(Deserialize, Default)]
struct QuakeMeta {
    #[serde(default)]
    pagination: Option<QuakePagination>,
}

#[derive(Deserialize, Default)]
struct QuakePagination {
    #[serde(default)]
    total: Option<usize>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "quake"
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

        // quake api doc https://quake.360.cn/quake/#/help
        let mut start = 0usize;
        let mut total_results: Option<usize> = None;

        loop {
            if ctx.out.limit_reached() || ctx.out.is_closed() {
                return;
            }

            let req_body = QuakeRequest {
                query: format!("domain: {}", ctx.domain),
                include: ["service.http.host"],
                latest: true,
                size: PAGE_SIZE,
                start,
            };
            let body = match serde_json::to_vec(&req_body) {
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
                        let headers = [("Content-Type", "application/json"), ("X-QuakeToken", key.as_str())];
                        session
                            .post(name, "https://quake.360.net/api/v3/search/quake_service", "", &headers, body)
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let parsed: QuakeResults = match resp.json() {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            if parsed.code != 0 {
                return ctx.out.error(parsed.message.unwrap_or_default()).await;
            }

            if total_results.is_none() {
                total_results = Some(
                    parsed
                        .meta
                        .and_then(|m| m.pagination)
                        .and_then(|p| p.total)
                        .unwrap_or(0),
                );
            }

            let data = parsed.data.unwrap_or_default();
            let count = data.len();

            for item in data {
                let subdomain = item
                    .service
                    .and_then(|s| s.http)
                    .and_then(|h| h.host)
                    .unwrap_or_default();
                if subdomain.contains("暂无权限") {
                    continue;
                }
                if !ctx.out.subdomain(subdomain).await {
                    return;
                }
            }

            if count == 0 || start + PAGE_SIZE >= total_results.unwrap_or(0) {
                break;
            }

            start += PAGE_SIZE;
        }
    }
}
