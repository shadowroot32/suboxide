//! commoncrawl source, ported from `sources/commoncrawl/commoncrawl.go`.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::archive::decode_line;
use crate::subscraping::{KeyRequirement, Source, SourceCtx};

const INDEX_URL: &str = "https://index.commoncrawl.org/collinfo.json";
const MAX_YEARS_BACK: i32 = 5;

#[derive(Deserialize)]
struct IndexResponse {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "cdx-api")]
    cdx_api: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "commoncrawl"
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
        ctx.out.request();
        let resp = match ctx.session.simple_get(ctx.name(), INDEX_URL).await {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let indexes: Vec<IndexResponse> = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let year = current_year();
        let mut search_indexes = Vec::new();
        for i in 0..MAX_YEARS_BACK {
            let yr = (year - i).to_string();
            if let Some(index) = indexes.iter().find(|idx| idx.id.contains(&yr)) {
                search_indexes.push(index.cdx_api.clone());
            }
        }

        for api_url in search_indexes {
            if !get_subdomains(&ctx, &api_url).await {
                break;
            }
        }
    }
}

async fn get_subdomains(ctx: &SourceCtx, search_url: &str) -> bool {
    let url = format!("{search_url}?url=*.{}", ctx.domain);
    ctx.out.request();
    let resp = match ctx
        .session
        .get(ctx.name(), &url, "", &[("Host", "index.commoncrawl.org")])
        .await
    {
        Ok(r) => r,
        Err(e) => {
            ctx.out.fail(&e).await;
            return false;
        }
    };

    for line in resp.text().lines() {
        if line.is_empty() {
            continue;
        }
        let decoded = decode_line(line);
        for sub in ctx.session.extractor.extract(&decoded) {
            if !sub.is_empty() && !ctx.out.subdomain(sub).await {
                return false;
            }
        }
        if ctx.out.limit_reached() {
            return false;
        }
    }
    true
}

/// Computes the current UTC calendar year from `SystemTime` without extra crates.
fn current_year() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }) as i32
}
