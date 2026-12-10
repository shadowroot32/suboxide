//! netlas source, ported from `sources/netlas/netlas.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

// Community-tier download cap; see subfinder #1765.
const COMMUNITY_DOWNLOAD_CAP: i64 = 200;

#[derive(Deserialize, Default)]
struct DomainsCountResponse {
    #[serde(default)]
    count: i64,
}

#[derive(Deserialize, Default)]
struct NetlasData {
    #[serde(default)]
    domain: String,
}

#[derive(Deserialize, Default)]
struct NetlasItem {
    #[serde(default)]
    data: NetlasData,
}

#[derive(Serialize)]
struct DownloadRequest<'a> {
    q: &'a str,
    fields: [&'static str; 1],
    source_type: &'static str,
    size: i64,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "netlas"
    }
    fn is_default(&self) -> bool {
        false
    }
    fn has_recursive_support(&self) -> bool {
        false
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

        let query = format!("domain:*.{} AND NOT domain:{}", ctx.domain, ctx.domain);
        let count_url = format!(
            "https://app.netlas.io/api/domains_count/?q={}",
            urlencoding::encode(&query)
        );

        let count_resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let count_url = count_url.clone();
                async move {
                    session
                        .get(name, &count_url, "", &[("accept", "application/json"), ("X-API-Key", &key)])
                        .await
                }
            })
            .await;

        let count_resp = match count_resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let domains_count: DomainsCountResponse = match count_resp.json() {
            Ok(c) => c,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let req_body = DownloadRequest {
            q: &query,
            fields: ["*"],
            source_type: "include",
            size: domains_count.count.clamp(0, COMMUNITY_DOWNLOAD_CAP),
        };
        let body = match serde_json::to_vec(&req_body) {
            Ok(b) => b,
            Err(e) => return ctx.out.fail(&e.into()).await,
        };

        let api_url = "https://app.netlas.io/api/domains/download/";
        let download_resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let body = body.clone();
                async move {
                    session
                        .post(
                            name,
                            api_url,
                            "",
                            &[
                                ("accept", "application/json"),
                                ("X-API-Key", &key),
                                ("Content-Type", "application/json"),
                            ],
                            body,
                        )
                        .await
                }
            })
            .await;

        let download_resp = match download_resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let items: Vec<NetlasItem> = match download_resp.json() {
            Ok(i) => i,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for item in items {
            if !ctx.out.subdomain(item.data.domain).await {
                return;
            }
        }
    }
}
