//! Provider API key probing (`-check-keys` / `-ck`), ported from `pkg/runner/keys.go`.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use crate::passive::Agent;
use crate::sources;
use crate::subscraping::{KeyRequirement, ResultType};

use super::Runner;

const KEY_PROBE_DOMAIN: &str = "projectdiscovery.io";
const MIN_REDACT_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStatus {
    Valid,
    Invalid,
    RateLimited,
    Error,
    Skipped,
    Unverified,
}

impl KeyStatus {
    fn as_str(self) -> &'static str {
        match self {
            KeyStatus::Valid => "valid",
            KeyStatus::Invalid => "invalid",
            KeyStatus::RateLimited => "rate-limited",
            KeyStatus::Error => "error",
            KeyStatus::Skipped => "skipped",
            KeyStatus::Unverified => "unverified",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyCheck {
    pub source: String,
    pub key: usize,
    pub status: KeyStatus,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Runner {
    pub async fn check_keys(&self, writer: &mut dyn Write) -> Result<()> {
        let checks = self.run_key_checks().await;
        if self.options.json {
            for check in &checks {
                serde_json::to_writer(&mut *writer, check)?;
                writer.write_all(b"\n")?;
            }
            return Ok(());
        }
        if checks.is_empty() {
            writeln!(writer, "no provider keys configured")?;
            return Ok(());
        }
        for check in &checks {
            if check.error.is_empty() {
                writeln!(writer, "{} key {}: {}", check.source, check.key, check.status.as_str())?;
            } else {
                writeln!(
                    writer,
                    "{} key {}: {} ({})",
                    check.source,
                    check.key,
                    check.status.as_str(),
                    check.error
                )?;
            }
        }
        Ok(())
    }

    async fn run_key_checks(&self) -> Vec<KeyCheck> {
        let domain = self
            .options
            .domain
            .first()
            .cloned()
            .unwrap_or_else(|| KEY_PROBE_DOMAIN.to_string());

        let mut handles = Vec::new();
        for name in self.keyed_sources() {
            let keys = self.provider_keys.get(&name).cloned().unwrap_or_default();
            let mut single_map = HashMap::new();
            single_map.insert(name.clone(), keys.clone());
            let base = Agent::new(std::slice::from_ref(&name), &[], false, false, &single_map);
            let limiter = base.build_rate_limiter(self.options.rate_limit, &self.rate_limits);
            let proxy = self.options.proxy.clone();
            let timeout = self.options.timeout;
            let max_body = self.options.max_response_body_size;
            let dom = domain.clone();

            handles.push(tokio::spawn(async move {
                let mut out = Vec::with_capacity(keys.len());
                for (i, key) in keys.into_iter().enumerate() {
                    let mut check =
                        probe_key(&name, &key, &dom, &proxy, limiter.clone(), timeout, max_body)
                            .await;
                    check.key = i + 1;
                    out.push(check);
                }
                out
            }));
        }

        let mut checks = Vec::new();
        for h in handles {
            if let Ok(mut part) = h.await {
                checks.append(&mut part);
            }
        }
        checks.sort_by(|a, b| a.source.cmp(&b.source).then(a.key.cmp(&b.key)));
        checks
    }

    fn keyed_sources(&self) -> Vec<String> {
        let mut names = Vec::new();
        for src in sources::all_sources() {
            let name = src.name().to_lowercase();
            if src.key_requirement() == KeyRequirement::NoKey {
                continue;
            }
            if self.provider_keys.get(&name).is_none_or(|k| k.is_empty()) {
                continue;
            }
            if !self.options.sources.is_empty()
                && !self.options.sources.iter().any(|s| s.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            if self
                .options
                .exclude_sources
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            names.push(name);
        }
        names
    }
}

async fn probe_key(
    name: &str,
    key: &str,
    domain: &str,
    proxy: &str,
    limiter: Arc<crate::subscraping::ratelimit::RateLimiter>,
    timeout: u64,
    max_body: usize,
) -> KeyCheck {
    let mut keys_map = HashMap::new();
    keys_map.insert(name.to_string(), vec![key.to_string()]);
    let agent = Arc::new(Agent::new(
        &[name.to_string()],
        &[],
        false,
        false,
        &keys_map,
    ));

    let mut rx = agent
        .clone()
        .enumerate_subdomains(
            domain.to_string(),
            proxy.to_string(),
            limiter,
            timeout,
            Duration::from_secs(timeout),
            1,
            max_body,
        )
        .await;

    let mut status = KeyStatus::Unverified;
    let mut first_err: Option<(Option<u16>, String)> = None;

    while let Some(res) = rx.recv().await {
        match res.kind {
            ResultType::Subdomain => {
                status = KeyStatus::Valid;
                first_err = None;
                break;
            }
            ResultType::Error => {
                if status != KeyStatus::Valid && first_err.is_none() {
                    first_err = Some((res.status, res.error.unwrap_or_default()));
                }
            }
        }
    }
    rx.close();

    if status == KeyStatus::Valid {
        return KeyCheck {
            source: name.to_string(),
            key: 0,
            status,
            error: String::new(),
        };
    }

    if let Some((http_status, msg)) = first_err {
        let (st, err) = classify_key_error(http_status, &msg, key);
        return KeyCheck {
            source: name.to_string(),
            key: 0,
            status: st,
            error: err,
        };
    }

    let skipped = agent
        .get_statistics()
        .get(name)
        .is_some_and(|s| s.skipped);
    KeyCheck {
        source: name.to_string(),
        key: 0,
        status: if skipped {
            KeyStatus::Skipped
        } else {
            KeyStatus::Unverified
        },
        error: String::new(),
    }
}

fn classify_key_error(http_status: Option<u16>, msg: &str, key: &str) -> (KeyStatus, String) {
    if let Some(code) = http_status {
        let text = format!("status {code}");
        return match code {
            401 | 403 => (KeyStatus::Invalid, text),
            429 => (KeyStatus::RateLimited, text),
            _ => (KeyStatus::Error, text),
        };
    }
    (KeyStatus::Error, redact_key(msg, key))
}

fn redact_key(msg: &str, key: &str) -> String {
    let mut out = msg.to_string();
    let mut parts = vec![key.to_string()];
    parts.extend(key.split(':').map(str::to_string));
    for part in parts {
        if part.len() < MIN_REDACT_LEN {
            continue;
        }
        let forms = [
            part.clone(),
            urlencoding::encode(&part).into_owned(),
            part.replace('\\', "\\\\").replace('"', "\\\""),
        ];
        for f in forms {
            out = out.replace(&f, "[redacted]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets() {
        let msg = "failed https://api.example.com?key=secret_token_12345&x=1";
        let redacted = redact_key(msg, "secret_token_12345");
        assert!(!redacted.contains("secret_token_12345"));
        assert!(redacted.contains("[redacted]"));
    }
}
