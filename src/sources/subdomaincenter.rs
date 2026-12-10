//! subdomaincenter source, ported from `sources/subdomaincenter/subdomaincenter.go`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

/// Number of names requested per authenticated page.
const PAGE_SIZE: usize = 10000;
const CRAWL_KEY_SUFFIX: &str = "crawl";

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

struct Page {
    names: Vec<String>,
    truncated: bool,
    next_offset: usize,
    authenticated: bool,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "subdomaincenter"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        true
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::OptionalKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let ring = KeyRing::new(ctx.keys.clone());
        let mut offset = 0usize;

        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let page = match fetch_page(&ctx, &ring, offset).await {
                Ok(p) => p,
                Err(e) => return ctx.out.fail(&e).await,
            };

            for name in &page.names {
                for subdomain in ctx.session.extractor.extract(name) {
                    if !ctx.out.subdomain(subdomain).await {
                        return;
                    }
                }
            }

            // The anonymous tier ignores limit/offset and answers with a single capped sample.
            if !page.authenticated || !page.truncated || page.names.is_empty() {
                return;
            }
            offset = page.next_offset;
        }
    }
}

async fn fetch_page(ctx: &SourceCtx, ring: &KeyRing<String>, offset: usize) -> anyhow::Result<Page> {
    let auth_flag = Arc::new(AtomicBool::new(false));
    let domain_encoded = urlencoding::encode(&ctx.domain).into_owned();
    let name = ctx.name();

    let resp = ring
        .run(|key: String| {
            let (api_key, crawl) = parse_api_key(&key);
            let authenticated = !api_key.is_empty();
            auth_flag.store(authenticated, Ordering::SeqCst);

            let mut url = format!("https://api.subdomain.center/?domain={domain_encoded}&engine=cuttlefish");
            if authenticated {
                url.push_str(&format!("&limit={PAGE_SIZE}&offset={offset}"));
            }
            if crawl && authenticated && offset == 0 {
                url.push_str("&crawl=true");
            }

            let api_key_owned = api_key.to_string();
            let session = ctx.session.clone();
            ctx.out.request();
            async move {
                if authenticated {
                    session
                        .get(name, &url, "", &[("Accept", "application/json"), ("X-API-Key", &api_key_owned)])
                        .await
                } else {
                    session.get(name, &url, "", &[("Accept", "application/json")]).await
                }
            }
        })
        .await?;

    let authenticated = auth_flag.load(Ordering::SeqCst);
    let truncated = resp
        .header("x-truncated")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let names = resp.json::<Option<Vec<String>>>()?.unwrap_or_default();

    let mut next_offset = offset + names.len();
    if let Some(next_header) = resp.header("x-next-offset") {
        if let Ok(next) = next_header.parse::<usize>() {
            if next > offset {
                next_offset = next;
            }
        }
    }

    Ok(Page {
        names,
        truncated,
        next_offset,
        authenticated,
    })
}

fn parse_api_key(key: &str) -> (&str, bool) {
    if let Some((api_key, suffix)) = key.split_once(':') {
        if suffix.eq_ignore_ascii_case(CRAWL_KEY_SUFFIX) {
            return (api_key, true);
        }
    }
    (key, false)
}
