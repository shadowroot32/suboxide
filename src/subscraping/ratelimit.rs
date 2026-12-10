//! Per-source request budgets, replacing projectdiscovery/ratelimit's
//! `MultiLimiter`. Each source gets `max_count` requests per `duration`
//! window; the window refills completely when it elapses.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::sync::Mutex;
use tokio::time::Instant;

struct Bucket {
    max_count: u64,
    duration: Duration,
    state: Mutex<(Instant, u64)>, // (window start, remaining)
}

impl Bucket {
    fn new(max_count: u64, duration: Duration) -> Self {
        Self { max_count, duration, state: Mutex::new((Instant::now(), max_count)) }
    }

    async fn take(&self) {
        loop {
            let mut st = self.state.lock().await;
            let now = Instant::now();
            if now.duration_since(st.0) >= self.duration {
                *st = (now, self.max_count);
            }
            if st.1 > 0 {
                st.1 -= 1;
                return;
            }
            let wake = st.0 + self.duration;
            drop(st);
            tokio::time::sleep_until(wake).await;
        }
    }
}

/// A set of named limiters. Unknown or unlimited sources never wait.
#[derive(Default)]
pub struct RateLimiter {
    buckets: HashMap<String, Bucket>,
}

/// A per-source rate (`count` requests per `duration`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub count: u64,
    pub duration: Duration,
}

impl RateLimiter {
    #[allow(dead_code)]
    pub fn unlimited() -> Self {
        Self::default()
    }

    /// Builds limits for `sources`. Priority is per-source (`-rls`) over the
    /// global `-rl` (per second) over unlimited.
    pub fn build(sources: &[&str], global: u64, custom: &HashMap<String, Rate>) -> Self {
        let mut buckets = HashMap::new();
        for &name in sources {
            let name = name.to_lowercase();
            let rate = match custom.get(&name) {
                Some(r) => {
                    let count = if r.count > 0 { r.count } else { global };
                    Some(Rate { count, duration: if r.duration.is_zero() { Duration::from_secs(1) } else { r.duration } })
                }
                None if global > 0 => Some(Rate { count: global, duration: Duration::from_secs(1) }),
                None => None,
            };
            if let Some(r) = rate {
                if r.count > 0 && r.count < u32::MAX as u64 {
                    buckets.insert(name, Bucket::new(r.count, r.duration));
                }
            }
        }
        Self { buckets }
    }

    pub async fn wait(&self, source: &str) {
        if let Some(b) = self.buckets.get(&source.to_lowercase()) {
            b.take().await;
        }
    }
}

/// Parses `n`, `n/s`, `n/ms`, `n/m`, `n/h` or `n/d`.
pub fn parse_rate(value: &str) -> Result<Rate> {
    let (count, unit) = match value.split_once('/') {
        Some((c, u)) => (c.trim(), u.trim()),
        None => (value.trim(), "s"),
    };
    let count: u64 = count.parse().map_err(|_| anyhow::anyhow!("invalid rate count {count:?}"))?;
    let duration = match unit {
        "ms" => Duration::from_millis(1),
        "s" | "" => Duration::from_secs(1),
        "m" => Duration::from_secs(60),
        "h" => Duration::from_secs(3600),
        "d" => Duration::from_secs(86400),
        other => bail!("invalid rate unit {other:?}"),
    };
    Ok(Rate { count, duration })
}

/// Default per-source limits from the Go `defaultRateLimits` (a later entry
/// for the same source wins, as in goflags' map).
pub const DEFAULT_RATE_LIMITS: &[&str] = &[
    "github=30/m",
    "fullhunt=60/m",
    "pugrecon=10/s",
    "robtex=4294967295/ms",
    "securitytrails=1/s",
    "shodan=1/s",
    "virustotal=4/m",
    "hackertarget=2/s",
    "waybackarchive=15/m",
    "whoisxmlapi=50/s",
    "securitytrails=2/s",
    "sitedossier=8/m",
    "netlas=1/s",
    "github=83/m",
    "hudsonrock=5/s",
    "urlscan=1/s",
];

/// Parses `key=rate` entries into a map.
pub fn parse_rate_map(entries: &[String]) -> Result<HashMap<String, Rate>> {
    let mut map = HashMap::new();
    for e in entries {
        for part in e.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (k, v) = part.split_once('=').ok_or_else(|| anyhow::anyhow!("invalid rate limit {part:?}, want key=value"))?;
            map.insert(k.trim().to_lowercase(), parse_rate(v)?);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rates() {
        assert_eq!(parse_rate("2/m").unwrap(), Rate { count: 2, duration: Duration::from_secs(60) });
        assert_eq!(parse_rate("5").unwrap().duration, Duration::from_secs(1));
        assert!(parse_rate("x/s").is_err());
    }
}
