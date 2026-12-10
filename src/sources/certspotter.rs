//! certspotter source, ported from `sources/certspotter/certspotter.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CertspotterObject {
    id: String,
    dns_names: Option<Vec<String>>,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "certspotter"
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
        // The key is optional: without one the API answers a small anonymous
        // quota per IP; an empty ring sends the request with no Authorization.
        let ring = KeyRing::new(ctx.keys.clone());
        let base_url = format!(
            "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names",
            ctx.domain
        );
        let mut after = String::new();

        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let req_url = if after.is_empty() {
                base_url.clone()
            } else {
                format!("{base_url}&after={}", urlencoding::encode(&after))
            };

            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    let req_url = req_url.clone();
                    async move {
                        if key.is_empty() {
                            session.get(name, &req_url, "", &[]).await
                        } else {
                            let auth = format!("Bearer {key}");
                            session.get(name, &req_url, "", &[("Authorization", &auth)]).await
                        }
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    if ring.is_empty() && e.downcast_ref::<StatusCodeError>().is_some_and(|s| s.status == 429) {
                        return ctx
                            .out
                            .fail(&e.context("certspotter anonymous rate limit reached, add an API key for more requests"))
                            .await;
                    }
                    return ctx.out.fail(&e).await;
                }
            };

            let certs: Vec<CertspotterObject> = match resp.json::<Option<Vec<CertspotterObject>>>() {
                Ok(d) => d.unwrap_or_default(),
                Err(e) => return ctx.out.fail(&e).await,
            };

            if certs.is_empty() {
                return;
            }

            // Certificates can carry SANs of other domains, so keep only names
            // under the queried domain.
            for cert in &certs {
                for name in cert.dns_names.as_deref().unwrap_or(&[]) {
                    for subdomain in ctx.session.extractor.extract(name) {
                        if !ctx.out.subdomain(subdomain).await {
                            return;
                        }
                    }
                }
            }

            after = certs.last().map(|c| c.id.clone()).unwrap_or_default();
            if after.is_empty() {
                return;
            }
        }
    }
}
