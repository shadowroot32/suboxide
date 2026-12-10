//! merklemap source, ported from `sources/merklemap/merklemap.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct MerklemapResult {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    #[allow(dead_code)]
    subject_common_name: String,
    #[serde(default)]
    #[allow(dead_code)]
    first_seen: String,
}

#[derive(Deserialize, Default)]
struct MerklemapResponse {
    #[serde(default)]
    count: isize,
    #[serde(default)]
    results: Vec<MerklemapResult>,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "merklemap"
    }
    fn is_default(&self) -> bool {
        false
    }
    fn has_recursive_support(&self) -> bool {
        true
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

        let query = urlencoding::encode(&format!("*.{}", ctx.domain)).into_owned();
        let base_url = format!("https://api.merklemap.com/v1/search?query={query}");
        let mut total_count = usize::MAX;
        let mut processed_results = 0usize;
        let mut page = 0usize;

        while processed_results < total_count {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }
            let page_url = format!("{base_url}&page={page}");
            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    let page_url = page_url.clone();
                    async move {
                        let auth = format!("Bearer {key}");
                        // Override random User-Agent to avoid triggering Cloudflare protection.
                        session
                            .get(
                                name,
                                &page_url,
                                "",
                                &[
                                    ("accept", "application/json"),
                                    ("User-Agent", "subfinder"),
                                    ("Authorization", &auth),
                                ],
                            )
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let page_resp: MerklemapResponse = match resp.json() {
                Ok(p) => p,
                Err(e) => return ctx.out.fail(&e).await,
            };

            if page == 0 {
                total_count = page_resp.count.max(0) as usize;
            }
            if page_resp.results.is_empty() {
                break;
            }

            for result in page_resp.results {
                processed_results += 1;
                if !ctx.out.subdomain(result.hostname).await {
                    return;
                }
            }

            page += 1;
        }
    }
}
