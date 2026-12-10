//! driftnet source, ported from `sources/driftnet/driftnet.go`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::future::join_all;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx, StatusCodeError};

const BASE_URL: &str = "https://api.driftnet.io/v1/";
const SUMMARY_LIMIT: usize = 10000;

struct EndpointConfig {
    endpoint: &'static str,
    param: &'static str,
    context: &'static str,
}

const ENDPOINTS: &[EndpointConfig] = &[
    EndpointConfig { endpoint: "ct/log", param: "field=host:", context: "cert-dns-name" },
    EndpointConfig { endpoint: "scan/protocols", param: "field=host:", context: "cert-dns-name" },
    EndpointConfig { endpoint: "scan/domains", param: "field=host:", context: "cert-dns-name" },
    EndpointConfig { endpoint: "domain/rdns", param: "host=", context: "dns-ptr" },
];

#[derive(Deserialize, Default)]
struct SummaryResponse {
    #[serde(default)]
    summary: Summary,
}

#[derive(Deserialize, Default)]
struct Summary {
    #[serde(default)]
    values: HashMap<String, i64>,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "driftnet"
    }
    fn is_default(&self) -> bool {
        true
    }
    fn has_recursive_support(&self) -> bool {
        true
    }
    fn key_requirement(&self) -> KeyRequirement {
        KeyRequirement::RequiredKey
    }

    async fn run(&self, ctx: SourceCtx) {
        let ring = Arc::new(KeyRing::new(ctx.keys.clone()));
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let ctx = Arc::new(ctx);
        let dedupe = Arc::new(Mutex::new(HashSet::<String>::new()));

        let tasks = ENDPOINTS
            .iter()
            .map(|ep| run_subsource(ctx.clone(), ring.clone(), dedupe.clone(), ep));
        join_all(tasks).await;
    }
}

async fn run_subsource(
    ctx: Arc<SourceCtx>,
    ring: Arc<KeyRing<String>>,
    dedupe: Arc<Mutex<HashSet<String>>>,
    ep: &'static EndpointConfig,
) {
    let request_url = format!(
        "{BASE_URL}{}?{}{}&summarize=host&summary_context={}&summary_limit={SUMMARY_LIMIT}",
        ep.endpoint,
        ep.param,
        urlencoding::encode(&ctx.domain),
        ep.context
    );

    let resp = ring
        .run(|key: String| {
            ctx.out.request();
            let session = ctx.session.clone();
            let name = ctx.name();
            let url = request_url.clone();
            async move {
                let auth = format!("Bearer {key}");
                session
                    .get(name, &url, "", &[("accept", "application/json"), ("authorization", auth.as_str())])
                    .await
            }
        })
        .await;

    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            // HTTP 204 is not an error from the Driftnet API (means no results).
            if e.downcast_ref::<StatusCodeError>().is_some_and(|s| s.status == 204) {
                return;
            }
            ctx.out.fail(&e).await;
            return;
        }
    };

    let summary: SummaryResponse = match resp.json() {
        Ok(v) => v,
        Err(e) => {
            ctx.out.fail(&e).await;
            return;
        }
    };

    let suffix = format!(".{}", ctx.domain);
    for subdomain in summary.summary.values.into_keys() {
        if !subdomain.ends_with(&suffix) {
            continue;
        }
        let inserted = dedupe.lock().unwrap().insert(subdomain.to_lowercase());
        if inserted && !ctx.out.subdomain(subdomain).await {
            return;
        }
    }
}
