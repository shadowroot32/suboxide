//! dnsdb source, ported from `sources/dnsdb/dnsdb.go`.

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

const URL_BASE: &str = "https://api.dnsdb.info/dnsdb/v2";

#[derive(Deserialize, Default)]
struct RateResponse {
    #[serde(default)]
    rate: Rate,
}

#[derive(Deserialize, Default)]
struct Rate {
    #[serde(default)]
    offset_max: Option<Value>,
}

#[derive(Deserialize, Default)]
struct SafResponse {
    #[serde(default)]
    cond: String,
    #[serde(default)]
    obj: DnsdbObj,
}

#[derive(Deserialize, Default)]
struct DnsdbObj {
    #[serde(default)]
    rrname: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "dnsdb"
    }
    fn is_default(&self) -> bool {
        false
    }
    fn has_recursive_support(&self) -> bool {
        true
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

        let mut offset_max = match get_max_offset(&ctx, &ring).await {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };
        let mut offset_key = ring.key();

        let url_template = format!("{URL_BASE}/lookup/rrset/name/*.{}?", ctx.domain);
        let mut offset: Option<u64> = None;
        let mut result_count: u64 = 0;

        loop {
            let url = match offset {
                Some(off) => format!("{url_template}limit=0&offset={off}&swclient=subfinder"),
                None => format!("{url_template}limit=0&swclient=subfinder"),
            };

            let resp = ring
                .run(|key: String| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    let url = url.clone();
                    async move {
                        session
                            .get(
                                name,
                                &url,
                                "",
                                &[("X-API-KEY", key.as_str()), ("Accept", "application/x-ndjson")],
                            )
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let mut resp_cond = String::new();
            for line in resp.text().lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: SafResponse = match serde_json::from_str(line) {
                    Ok(v) => v,
                    Err(e) => return ctx.out.fail(&anyhow::Error::from(e)).await,
                };
                resp_cond = entry.cond;
                if resp_cond.is_empty() || resp_cond == "ongoing" {
                    if !entry.obj.rrname.is_empty() {
                        let value = entry.obj.rrname.strip_suffix('.').unwrap_or(&entry.obj.rrname);
                        result_count += 1;
                        if !ctx.out.subdomain(value).await {
                            return;
                        }
                    }
                } else if resp_cond != "begin" {
                    break;
                }
            }

            if resp_cond == "limited" {
                let served_by = ring.key();
                if served_by != offset_key {
                    offset_max = match get_max_offset(&ctx, &ring).await {
                        Ok(v) => v,
                        Err(e) => return ctx.out.fail(&e).await,
                    };
                    offset_key = ring.key();
                }
                if offset_max != 0 && result_count <= offset_max {
                    offset = Some(result_count);
                    continue;
                }
            } else if resp_cond != "succeeded" {
                ctx.out
                    .error(format!("{} terminated with condition: {resp_cond}", ctx.name()))
                    .await;
            }
            break;
        }
    }
}

async fn get_max_offset(ctx: &SourceCtx, ring: &KeyRing<String>) -> Result<u64> {
    let url = format!("{URL_BASE}/rate_limit");
    let resp = ring
        .run(|key: String| {
            ctx.out.request();
            let session = ctx.session.clone();
            let name = ctx.name();
            let url = url.clone();
            async move {
                session
                    .get(
                        name,
                        &url,
                        "",
                        &[("X-API-KEY", key.as_str()), ("Accept", "application/x-ndjson")],
                    )
                    .await
            }
        })
        .await?;

    let rate_resp: RateResponse = resp.json()?;
    match rate_resp.rate.offset_max {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_u64().context("invalid offset_max number"),
        Some(Value::String(s)) if s == "n/a" => Ok(0),
        Some(Value::String(s)) => s.parse::<u64>().context("invalid offset_max string"),
        Some(other) => anyhow::bail!("unexpected offset_max value: {other}"),
    }
}
