//! domainsproject source, ported from `sources/domainsproject/domainsproject.go`.

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;

use crate::subscraping::{create_multipart_keys, KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct DomainsProjectResponse {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    error: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "domainsproject"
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
        let keys: Vec<(String, String)> = create_multipart_keys(&ctx.keys)
            .into_iter()
            .filter(|(u, p)| !u.is_empty() && !p.is_empty())
            .collect();
        let ring = KeyRing::new(keys);
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let search_url = format!("https://api.domainsproject.org/api/tld/search?domain={}", ctx.domain);
        let resp = ring
            .run(|(username, password): (String, String)| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = search_url.clone();
                async move {
                    session
                        .request(
                            Method::GET,
                            name,
                            &url,
                            "",
                            &[],
                            None,
                            Some((username.as_str(), password.as_str())),
                        )
                        .await
                }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let response: DomainsProjectResponse = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        if !response.error.is_empty() {
            return ctx.out.error(&response.error).await;
        }

        for subdomain in response.domains {
            if !subdomain.starts_with('.') && !ctx.out.subdomain(subdomain).await {
                return;
            }
        }
    }
}
