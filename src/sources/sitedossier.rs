//! sitedossier source, ported from `sources/sitedossier/sitedossier.go`.

use std::collections::HashSet;
use std::sync::LazyLock;

use async_trait::async_trait;
use regex::Regex;

use crate::subscraping::{KeyRequirement, Source, SourceCtx, StatusCodeError};

static RE_NEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<a href="([A-Za-z0-9/.]+)"><b>"#).expect("valid sitedossier regex"));

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "sitedossier"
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
        let mut visited = HashSet::new();
        let mut url = format!("http://www.sitedossier.com/parentdomain/{}", ctx.domain);

        loop {
            // A page that links back to one already read would loop indefinitely.
            if !visited.insert(url.clone()) {
                return;
            }
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            ctx.out.request();
            let src = match ctx.session.simple_get(ctx.name(), &url).await {
                Ok(resp) => resp.text(),
                Err(e) => match e.downcast_ref::<StatusCodeError>() {
                    Some(sce) if sce.status == 404 => String::from_utf8_lossy(&sce.body).into_owned(),
                    _ => return ctx.out.fail(&e).await,
                },
            };

            for subdomain in ctx.session.extractor.extract(&src) {
                if !ctx.out.subdomain(subdomain).await {
                    return;
                }
            }

            match RE_NEXT.captures(&src).and_then(|caps| caps.get(1)) {
                Some(next_path) => {
                    url = format!("http://www.sitedossier.com{}", next_path.as_str());
                }
                None => break,
            }
        }
    }
}
