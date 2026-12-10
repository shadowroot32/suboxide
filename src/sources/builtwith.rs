//! builtwith source, ported from `sources/builtwith/builtwith.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{KeyRequirement, KeyRing, Source, SourceCtx};

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BuiltwithResponse {
    #[serde(rename = "Results")]
    results: Option<Vec<ResultItem>>,
    #[serde(rename = "Errors")]
    errors: Option<Vec<ErrorItem>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ErrorItem {
    #[serde(rename = "Message")]
    message: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ResultItem {
    #[serde(rename = "Result")]
    result: ResultBody,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ResultBody {
    #[serde(rename = "Paths")]
    paths: Option<Vec<PathItem>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PathItem {
    #[serde(rename = "Domain")]
    domain: String,
    #[allow(dead_code)]
    #[serde(rename = "Url")]
    url: String,
    #[serde(rename = "SubDomain")]
    sub_domain: String,
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "builtwith"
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

        let domain = ctx.domain.clone();
        let resp = ring
            .run(|key: String| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = format!(
                    "https://api.builtwith.com/v21/api.json?KEY={key}&HIDETEXT=yes&HIDEDL=yes&NOLIVE=yes&NOMETA=yes&NOPII=yes&NOATTR=yes&LOOKUP={domain}"
                );
                async move { session.simple_get(name, &url).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let data: BuiltwithResponse = match resp.json() {
            Ok(d) => d,
            Err(e) => return ctx.out.fail(&e).await,
        };

        // The API reports failures such as an invalid key with HTTP 200.
        let errors = data.errors.unwrap_or_default();
        if let Some(first) = errors.first() {
            return ctx.out.error(&first.message).await;
        }

        for result in data.results.unwrap_or_default() {
            for path in result.result.paths.unwrap_or_default() {
                // The root domain is listed without a subdomain label.
                if path.sub_domain.is_empty() || path.domain.is_empty() {
                    continue;
                }
                if !ctx.out.subdomain(format!("{}.{}", path.sub_domain, path.domain)).await {
                    return;
                }
            }
        }
    }
}
