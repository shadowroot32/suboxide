//! intelx source, ported from `sources/intelx/intelx.go`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{create_multipart_keys, KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize, Default)]
struct SearchResponse {
    #[serde(default)]
    id: String,
    #[serde(default)]
    #[allow(dead_code)]
    status: i32,
}

#[derive(Deserialize, Default)]
struct Selector {
    #[serde(default)]
    selectorvalue: String,
}

#[derive(Deserialize, Default)]
struct SearchResult {
    #[serde(default)]
    selectors: Vec<Selector>,
    #[serde(default)]
    status: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SearchRequest<'a> {
    term: &'a str,
    maxresults: i32,
    media: i32,
    target: i32,
    terminate: Option<Vec<i32>>,
    timeout: i32,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "intelx"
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
        let valid_keys: Vec<(String, String)> = create_multipart_keys(&ctx.keys)
            .into_iter()
            .filter(|(host, key)| !host.is_empty() && !key.is_empty())
            .collect();
        let ring = KeyRing::new(valid_keys);
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let req_body = SearchRequest {
            term: &ctx.domain,
            maxresults: 100000,
            media: 0,
            target: 1,
            terminate: None,
            timeout: 20,
        };
        let body = match serde_json::to_vec(&req_body) {
            Ok(b) => b,
            Err(e) => return ctx.out.fail(&e.into()).await,
        };

        let resp = ring
            .run(|(host, key): (String, String)| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let body = body.clone();
                let url = format!("https://{host}/phonebook/search?k={key}");
                async move { session.simple_post(name, &url, "application/json", body).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let search_resp: SearchResponse = match resp.json() {
            Ok(p) => p,
            Err(e) => return ctx.out.fail(&e).await,
        };

        // The search ID belongs to the key that created it, so polling stays on that key.
        let (host, key) = ring.key();
        let results_url = format!(
            "https://{host}/phonebook/search/result?k={key}&id={}&limit=10000",
            search_resp.id
        );

        let mut status = 0;
        while status == 0 || status == 3 {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }
            ctx.out.request();
            let resp = match ctx.session.simple_get(ctx.name(), &results_url).await {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };
            let result_resp: SearchResult = match resp.json() {
                Ok(p) => p,
                Err(e) => return ctx.out.fail(&e).await,
            };

            status = result_resp.status;
            for item in result_resp.selectors {
                if !ctx.out.subdomain(item.selectorvalue).await {
                    return;
                }
            }
        }
    }
}
