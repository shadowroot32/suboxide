//! crtname source, ported from `sources/crtname/crtname.go`.

use async_trait::async_trait;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

const SEARCH_URL: &str = "https://crt.name/v1/search?apex=";

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "crtname"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        false
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::OptionalKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let endpoint = format!("{SEARCH_URL}{}", urlencoding::encode(&ctx.domain));
        let ring = KeyRing::new(ctx.keys.clone());
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let endpoint = endpoint.clone();
                async move {
                    let mut headers = vec![("User-Agent", "subfinder")];
                    let auth;
                    if !key.is_empty() {
                        auth = format!("Bearer {key}");
                        headers.push(("Authorization", auth.as_str()));
                    }
                    session.get(name, &endpoint, "", &headers).await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for line in resp.text().lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("*.") {
                continue;
            }
            for sub in ctx.session.extractor.extract(line) {
                if !ctx.out.subdomain(sub).await {
                    return;
                }
            }
        }
    }
}
