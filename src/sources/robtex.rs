//! robtex source, ported from `sources/robtex/robtext.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

const ADDR_RECORD: &str = "A";
const IPV6_ADDR_RECORD: &str = "AAAA";
const BASE_URL: &str = "https://proapi.robtex.com/pdns";

#[derive(Deserialize, Default)]
struct RobtexResult {
    #[serde(default)]
    #[allow(dead_code)]
    rrname: Option<String>,
    #[serde(default)]
    rrdata: Option<String>,
    #[serde(default)]
    rrtype: Option<String>,
}

async fn enumerate(ctx: &SourceCtx, ring: &KeyRing<String>, target_url: &str) -> anyhow::Result<Vec<RobtexResult>> {
    let resp = ring
        .run(|key: String| {
            ctx.out.request();
            let url = format!("{target_url}?key={key}");
            let session = ctx.session.clone();
            let name = ctx.name();
            async move {
                let headers = [("Content-Type", "application/x-ndjson")];
                session.get(name, &url, "", &headers).await
            }
        })
        .await?;

    let mut out = Vec::new();
    for line in resp.text().lines() {
        if line.is_empty() {
            continue;
        }
        let item: RobtexResult = serde_json::from_str(line)?;
        out.push(item);
    }
    Ok(out)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "robtex"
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
        let ring = KeyRing::new(ctx.keys.clone());
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let ips = match enumerate(&ctx, &ring, &format!("{BASE_URL}/forward/{}", ctx.domain)).await {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for res in ips {
            if ctx.out.limit_reached() || ctx.out.is_closed() {
                return;
            }
            let rrtype = res.rrtype.as_deref().unwrap_or("");
            if rrtype == ADDR_RECORD || rrtype == IPV6_ADDR_RECORD {
                let ip = res.rrdata.as_deref().unwrap_or("");
                let domains = match enumerate(&ctx, &ring, &format!("{BASE_URL}/reverse/{ip}")).await {
                    Ok(v) => v,
                    Err(e) => return ctx.out.fail(&e).await,
                };
                for entry in domains {
                    if let Some(rrdata) = entry.rrdata
                        && !ctx.out.subdomain(rrdata).await
                    {
                        return;
                    }
                }
            }
        }
    }
}
