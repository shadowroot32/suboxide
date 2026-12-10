//! rapiddns source, ported from `sources/rapiddns/rapiddns.go`.

use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use crate::subscraping::{KeyRequirement, Source, SourceCtx};

static PAGE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"class="page-link" href="/subdomain/[^"]+\?page=(\d+)">"#).expect("valid regex"));

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "rapiddns"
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
        let mut page = 1usize;
        let mut max_pages = 1usize;

        loop {
            if ctx.out.limit_reached() || ctx.out.is_closed() {
                return;
            }

            ctx.out.request();
            let url = format!("https://rapiddns.io/subdomain/{}?page={page}&full=1", ctx.domain);
            let resp = match ctx.session.simple_get(ctx.name(), &url).await {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let src = resp.text();
            for sub in ctx.session.extractor.extract(&src) {
                if !ctx.out.subdomain(sub).await {
                    return;
                }
            }

            if max_pages == 1
                && let Some(cap) = PAGE_PATTERN.captures_iter(&src).last()
                && let Some(m) = cap.get(1)
            {
                max_pages = m.as_str().parse::<usize>().unwrap_or(0);
            }

            if page >= max_pages {
                break;
            }
            page += 1;
        }
    }
}
