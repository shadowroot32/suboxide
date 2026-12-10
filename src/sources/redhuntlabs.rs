//! redhuntlabs source, ported from `sources/redhuntlabs/redhuntlabs.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Response, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

const PAGE_SIZE: usize = 1000;

#[derive(Deserialize, Default)]
struct RedhuntResponse {
    #[serde(default)]
    subdomains: Option<Vec<String>>,
    #[serde(default)]
    metadata: Option<ResponseMetadata>,
}

#[derive(Deserialize, Default)]
struct ResponseMetadata {
    #[serde(default)]
    result_count: Option<usize>,
}

async fn get_page(ctx: &SourceCtx, ring: &KeyRing<String>, page: usize) -> anyhow::Result<Response> {
    ring.run(|key: String| {
        ctx.out.request();
        let parts: Vec<&str> = key.split(':').collect();
        let url = format!("{}:{}?domain={}&page={page}&page_size={PAGE_SIZE}", parts[0], parts[1], ctx.domain);
        let blobr_key = parts[2].to_string();
        let session = ctx.session.clone();
        let name = ctx.name();
        async move {
            let headers = [("X-BLOBR-KEY", blobr_key.as_str()), ("User-Agent", "subfinder")];
            session.get(name, &url, "", &headers).await
        }
    })
    .await
}

async fn emit_results(ctx: &SourceCtx, subdomains: Vec<String>) -> bool {
    for subdomain in subdomains {
        if !ctx.out.subdomain(subdomain).await {
            return false;
        }
    }
    true
}

fn format_limit_error(err: &anyhow::Error) -> String {
    format!(
        "encountered error: {err:#}; note: if you get a 'limit has been reached' error, head over to https://devportal.redhuntlabs.com"
    )
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "redhuntlabs"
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
        // Keys are "<base url>:<blobr key>"; the colon after the URL scheme makes three parts.
        let valid_keys: Vec<String> = ctx.keys.iter().filter(|k| k.split(':').count() == 3).cloned().collect();
        let ring = KeyRing::new(valid_keys);
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let resp = match get_page(&ctx, &ring, 1).await {
            Ok(r) => r,
            Err(e) => return ctx.out.error(format_limit_error(&e)).await,
        };

        let first: RedhuntResponse = match resp.json() {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        if !emit_results(&ctx, first.subdomains.unwrap_or_default()).await {
            return;
        }

        let result_count = first.metadata.and_then(|m| m.result_count).unwrap_or(0);
        if result_count > PAGE_SIZE {
            let total_pages = result_count.div_ceil(PAGE_SIZE);
            for page in 2..=total_pages {
                if ctx.out.limit_reached() || ctx.out.is_closed() {
                    return;
                }
                let resp = match get_page(&ctx, &ring, page).await {
                    Ok(r) => r,
                    Err(e) => return ctx.out.error(format_limit_error(&e)).await,
                };
                let next: RedhuntResponse = match resp.json() {
                    Ok(r) => r,
                    Err(e) => {
                        ctx.out.fail(&e).await;
                        continue;
                    }
                };
                if !emit_results(&ctx, next.subdomains.unwrap_or_default()).await {
                    return;
                }
            }
        }
    }
}
