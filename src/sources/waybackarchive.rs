//! waybackarchive source, ported from `sources/waybackarchive/waybackarchive.go`.

use async_trait::async_trait;

use crate::subscraping::archive::decode_line;
use crate::subscraping::{KeyRequirement, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "waybackarchive"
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
            "http://web.archive.org/cdx/search/cdx?url=*.{}/*&output=txt&fl=original&collapse=urlkey",
            ctx.domain
        );

        ctx.out.request();
        let resp = match ctx.session.simple_get(ctx.name(), &url).await {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for line in resp.text().lines() {
            if ctx.out.is_closed() {
                return;
            }
            if line.is_empty() {
                continue;
            }
            let decoded = decode_line(line);
            for subdomain in ctx.session.extractor.extract(&decoded) {
                if !ctx.out.subdomain(subdomain.to_lowercase()).await {
                    return;
                }
            }
        }
    }
}
