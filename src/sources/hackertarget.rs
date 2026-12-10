//! hackertarget source, ported from `sources/hackertarget/hackertarget.go`.
//! This file is the reference template for all source ports.

use async_trait::async_trait;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct HackerTarget;

pub fn new() -> Box<dyn Source> {
    Box::new(HackerTarget)
}

#[async_trait]
impl Source for HackerTarget {
    fn name(&self) -> &'static str {
        "hackertarget"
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
        let base = format!("https://api.hackertarget.com/hostsearch/?q={}", ctx.domain);
        let ring = KeyRing::new(ctx.keys.clone());
        let resp = ring
            .run(|key: String| {
                let url = if key.is_empty() { base.clone() } else { format!("{base}&apikey={key}") };
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                async move { session.simple_get(name, &url).await }
            })
            .await;
        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let mut first = true;
        for line in resp.text().lines() {
            if line.is_empty() {
                continue;
            }
            if first {
                first = false;
                if is_error_body(line) {
                    return ctx.out.error(line).await;
                }
            }
            for sub in ctx.session.extractor.extract(line) {
                if !ctx.out.subdomain(sub).await {
                    return;
                }
            }
        }
    }
}

fn is_error_body(line: &str) -> bool {
    if line.contains(',') {
        return false;
    }
    let l = line.to_lowercase();
    l.starts_with("error") || l.starts_with("api count exceeded")
}
