//! censys source, ported from `sources/censys/censys.go`.

use async_trait::async_trait;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::subscraping::{create_multipart_keys, KeyRequirement, KeyRing, Source, SourceCtx};

const MAX_CENSYS_PAGES: usize = 10;
const MAX_PER_PAGE: usize = 100;
const BASE_URL: &str = "https://api.platform.censys.io";
const SEARCH_ENDPOINT: &str = "/v3/global/search/query";
const QUERY_PREFIX: &str = "cert.names: ";
const AUTH_HEADER_PREFIX: &str = "Bearer ";
const CONTENT_TYPE_JSON: &str = "application/json";
const ORG_ID_HEADER: &str = "X-Organization-ID";

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Serialize)]
struct SearchRequest {
    query: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    page_size: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    cursor: String,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CensysResponse {
    result: CensysResult,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CensysResult {
    hits: Option<Vec<Hit>>,
    #[allow(dead_code)]
    total_hits: i64,
    next_page_token: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Hit {
    certificate_v1: CertificateV1,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CertificateV1 {
    resource: Resource,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Resource {
    names: Option<Vec<String>>,
}

/// Parses `"PAT:ORG_ID"` keys as well as single `"PAT"` keys without an org ID,
/// dropping any entry with an empty PAT.
fn parse_api_keys(keys: &[String]) -> Vec<(String, String)> {
    let mut parsed = create_multipart_keys(keys);
    for key in keys {
        if !key.contains(':') && !key.is_empty() {
            parsed.push((key.clone(), String::new()));
        }
    }
    parsed.retain(|(pat, _)| !pat.is_empty());
    parsed
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "censys"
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
        let ring = KeyRing::new(parse_api_keys(&ctx.keys));
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let api_url = format!("{BASE_URL}{SEARCH_ENDPOINT}");
        let mut cursor = String::new();
        let mut current_page = 1;

        loop {
            if ctx.out.is_closed() || ctx.out.limit_reached() {
                return;
            }

            let req_body = SearchRequest {
                query: format!("{QUERY_PREFIX}{}", ctx.domain),
                fields: vec!["cert.names".to_string()],
                page_size: MAX_PER_PAGE,
                cursor: cursor.clone(),
            };
            let body_bytes = match serde_json::to_vec(&req_body) {
                Ok(b) => b,
                Err(e) => return ctx.out.fail(&e.into()).await,
            };

            let resp = ring
                .run(|(pat, org_id): (String, String)| {
                    ctx.out.request();
                    let session = ctx.session.clone();
                    let name = ctx.name();
                    let api_url = api_url.clone();
                    let body = body_bytes.clone();
                    async move {
                        let auth = format!("{AUTH_HEADER_PREFIX}{pat}");
                        let mut headers = vec![("Content-Type", CONTENT_TYPE_JSON), ("Authorization", auth.as_str())];
                        if !org_id.is_empty() {
                            headers.push((ORG_ID_HEADER, org_id.as_str()));
                        }
                        session
                            .request(Method::POST, name, &api_url, "", &headers, Some(body), None)
                            .await
                    }
                })
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => return ctx.out.fail(&e).await,
            };

            let data: CensysResponse = match resp.json() {
                Ok(d) => d,
                Err(e) => return ctx.out.fail(&e).await,
            };

            for hit in data.result.hits.unwrap_or_default() {
                for name in hit.certificate_v1.resource.names.unwrap_or_default() {
                    if !ctx.out.subdomain(name).await {
                        return;
                    }
                }
            }

            cursor = data.result.next_page_token;
            if cursor.is_empty() || current_page >= MAX_CENSYS_PAGES {
                break;
            }
            current_page += 1;
        }
    }
}
