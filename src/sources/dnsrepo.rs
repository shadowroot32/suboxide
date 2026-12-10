//! dnsrepo source, ported from `sources/dnsrepo/dnsrepo.go`.

use async_trait::async_trait;
use serde::Deserialize;

use crate::subscraping::{create_multipart_keys, KeyRequirement, KeyRing, Source, SourceCtx};

#[derive(Deserialize)]
struct DnsRepoEntry {
    #[serde(default)]
    domain: String,
}

pub struct Src;

pub fn new() -> Box<dyn Source> {
    Box::new(Src)
}

#[async_trait]
impl Source for Src {
    fn name(&self) -> &'static str {
        "dnsrepo"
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
        let keys: Vec<(String, String)> = create_multipart_keys(&ctx.keys)
            .into_iter()
            .filter(|(token, api_key)| !token.is_empty() && !api_key.is_empty())
            .collect();
        let ring = KeyRing::new(keys);
        if ring.is_empty() {
            ctx.out.skip();
            return;
        }

        let resp = ring
            .run(|(token, api_key): (String, String)| {
                ctx.out.request();
                let session = ctx.session.clone();
                let name = ctx.name();
                let url = format!("https://dnsarchive.net/api/?apikey={api_key}&search={}", ctx.domain);
                async move { session.get(name, &url, "", &[("X-API-Access", token.as_str())]).await }
            })
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(e) => return ctx.out.fail(&e).await,
        };

        let result: Vec<DnsRepoEntry> = match resp.json() {
            Ok(v) => v,
            Err(e) => return ctx.out.fail(&e).await,
        };

        for entry in result {
            let value = entry.domain.strip_suffix('.').unwrap_or(&entry.domain);
            if !ctx.out.subdomain(value).await {
                return;
            }
        }
    }
}
