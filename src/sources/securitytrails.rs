//! securitytrails source, ported from `sources/securitytrails/securitytrails.go`.

use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::subscraping::{KeyRequirement, KeyRing, Response, Source, SourceCtx, StatusCodeError};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct ListRequest {
    query: String,
}

#[derive(Deserialize, Default)]
struct SecurityTrailsMeta {
    #[serde(default)]
    scroll_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct SecurityTrailsRecord {
    #[serde(default)]
    hostname: Option<String>,
}

#[derive(Deserialize, Default)]
struct SecurityTrailsResponse {
    #[serde(default)]
    meta: Option<SecurityTrailsMeta>,
    #[serde(default)]
    records: Option<Vec<SecurityTrailsRecord>>,
    #[serde(default)]
    subdomains: Option<Vec<String>>,
}

/// Common two-label ICANN public suffixes so apex extraction preserves the
/// registrable domain for multi-level ccTLDs (while ignoring private PSL entries
/// like fedoraproject.org).
const TWO_LABEL_ICANN_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "ad.jp", "gr.jp", "lg.jp",
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "mil.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in", "gov.in", "res.in",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr", "pe.kr", "ac.kr",
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "edu.za",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", "school.nz", "geek.nz", "gen.nz", "kiwi.nz",
    "com.mx", "org.mx", "gob.mx", "net.mx", "edu.mx",
    "com.ar", "org.ar", "net.ar", "gov.ar", "gob.ar", "edu.ar",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "bel.tr", "gen.tr", "biz.tr", "info.tr", "web.tr",
    "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg", "per.sg",
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "idv.hk",
    "com.my", "org.my", "net.my", "edu.my", "gov.my",
    "co.id", "or.id", "go.id", "ac.id", "sch.id", "web.id", "my.id", "biz.id",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
    "com.pl", "org.pl", "net.pl", "edu.pl", "gov.pl", "info.pl", "biz.pl",
    "com.ru", "org.ru", "net.ru", "pp.ru",
    "com.ua", "org.ua", "net.ua", "edu.ua", "gov.ua", "in.ua",
    "co.th", "or.th", "ac.th", "go.th", "in.th", "mi.th", "net.th",
    "com.vn", "org.vn", "net.vn", "edu.vn", "gov.vn", "int.vn", "ac.vn", "biz.vn", "info.vn",
    "com.ph", "org.ph", "net.ph", "edu.ph", "gov.ph",
    "com.eg", "org.eg", "net.eg", "edu.eg", "gov.eg",
    "com.sa", "org.sa", "net.sa", "edu.sa", "gov.sa",
    "com.pk", "org.pk", "net.pk", "edu.pk", "gov.pk",
    "com.ng", "org.ng", "net.ng", "edu.ng", "gov.ng",
    "com.bd", "org.bd", "net.bd", "edu.bd", "gov.bd",
    "com.co", "org.co", "net.co", "edu.co", "gov.co",
    "com.pe", "org.pe", "net.pe", "edu.pe", "gob.pe",
    "com.ve", "org.ve", "net.ve", "edu.ve", "gob.ve",
    "com.ec", "org.ec", "net.ec", "edu.ec", "gob.ec",
    "com.uy", "org.uy", "net.uy", "edu.uy", "gub.uy",
    "co.ke", "or.ke", "ne.ke", "ac.ke", "go.ke",
    "com.es", "org.es", "nom.es", "gob.es", "edu.es",
    "co.at", "or.at", "ac.at", "gv.at",
    "com.pt", "org.pt", "net.pt", "edu.pt", "gov.pt",
    "com.fr", "asso.fr", "nom.fr", "gouv.fr",
    "co.ae", "net.ae", "org.ae", "ac.ae", "gov.ae",
    "com.qa", "org.qa", "net.qa", "edu.qa", "gov.qa",
];

fn extract_apex(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() <= 2 {
        return domain.to_string();
    }
    let last2 = format!(
        "{}.{}",
        labels[labels.len() - 2].to_ascii_lowercase(),
        labels[labels.len() - 1].to_ascii_lowercase()
    );
    let apex_labels = if TWO_LABEL_ICANN_SUFFIXES.contains(&last2.as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(apex_labels)..].join(".")
}

async fn send_post(
    ctx: &SourceCtx,
    ring: &KeyRing<String>,
    forbidden: &AtomicBool,
    url: &str,
    body: Vec<u8>,
) -> anyhow::Result<Response> {
    ring.run(|key: String| {
        ctx.out.request();
        let session = ctx.session.clone();
        let name = ctx.name();
        let body = body.clone();
        async move {
            let headers = [("Content-Type", "application/json"), ("APIKEY", key.as_str())];
            let res = session.post(name, url, "", &headers, body).await;
            if let Err(ref e) = res
                && e.downcast_ref::<StatusCodeError>().is_some_and(|s| s.status == 403)
            {
                forbidden.store(true, Ordering::Relaxed);
            }
            res
        }
    })
    .await
}

async fn send_get(
    ctx: &SourceCtx,
    ring: &KeyRing<String>,
    forbidden: &AtomicBool,
    url: &str,
) -> anyhow::Result<Response> {
    ring.run(|key: String| {
        ctx.out.request();
        let session = ctx.session.clone();
        let name = ctx.name();
        async move {
            let headers = [("Content-Type", "application/json"), ("APIKEY", key.as_str())];
            let res = session.get(name, url, "", &headers).await;
            if let Err(ref e) = res
                && e.downcast_ref::<StatusCodeError>().is_some_and(|s| s.status == 403)
            {
                forbidden.store(true, Ordering::Relaxed);
            }
            res
        }
    })
    .await
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "securitytrails"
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

        let mut scroll_id = String::new();
        let apex = extract_apex(&ctx.domain);
        let domain_suffix = format!(".{}", ctx.domain);

        loop {
            if ctx.out.limit_reached() || ctx.out.is_closed() {
                return;
            }

            let forbidden = AtomicBool::new(false);
            let mut resp = if scroll_id.is_empty() {
                let req_body = ListRequest {
                    query: format!("apex_domain='{}'", ctx.domain),
                };
                let body = match serde_json::to_vec(&req_body) {
                    Ok(b) => b,
                    Err(e) => return ctx.out.fail(&e.into()).await,
                };
                send_post(
                    &ctx,
                    &ring,
                    &forbidden,
                    "https://api.securitytrails.com/v1/domains/list?include_ips=false&scroll=true",
                    body,
                )
                .await
            } else {
                let url = format!("https://api.securitytrails.com/v1/scroll/{scroll_id}");
                send_get(&ctx, &ring, &forbidden, &url).await
            };

            if resp.is_err() && forbidden.load(Ordering::Relaxed) {
                let url = format!("https://api.securitytrails.com/v1/domain/{}/subdomains", ctx.domain);
                resp = send_get(&ctx, &ring, &forbidden, &url).await;
            }

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let parsed: SecurityTrailsResponse = match resp.json() {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            for record in parsed.records.unwrap_or_default() {
                if let Some(hostname) = record.hostname
                    && !ctx.out.subdomain(hostname).await
                {
                    return;
                }
            }

            for label in parsed.subdomains.unwrap_or_default() {
                let subdomain = format!("{}.{apex}", label.trim_end_matches('.'));
                if !subdomain.ends_with(&domain_suffix) {
                    continue;
                }
                if !ctx.out.subdomain(subdomain).await {
                    return;
                }
            }

            scroll_id = parsed.meta.and_then(|m| m.scroll_id).unwrap_or_default();
            if scroll_id.is_empty() {
                break;
            }
        }
    }
}
