//! Recursive sub-zone enumeration, ported from `pkg/runner/recursion.go`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::logger;
use crate::subscraping::ratelimit::RateLimiter;
use crate::subscraping::{ResultType, Statistics, SubResult};

use super::stats::add_statistics;
use super::util::{is_valid_subdomain, normalize_subdomain, source_subdomain};
use super::Runner;

const MIN_ZONE_HOSTS: usize = 10;

impl Runner {
    pub fn enumerate_domain_passive(
        &self,
        domain: &str,
        shared_limiter: Option<Arc<RateLimiter>>,
    ) -> (mpsc::Receiver<SubResult>, JoinHandle<HashMap<String, Statistics>>) {
        let domain = normalize_subdomain(domain);
        let max_enum_time = Duration::from_secs(self.options.max_enumeration_time * 60);
        let agent = Arc::new(self.new_passive_agent());
        let limiter = shared_limiter
            .unwrap_or_else(|| agent.build_rate_limiter(self.options.rate_limit, &self.rate_limits));
        let rec_zones = self.options.recursive_zones;
        let rec_agent = if rec_zones > 0 {
            Some(Arc::new(self.new_passive_agent().recursive_only()))
        } else {
            None
        };
        let proxy = self.options.proxy.clone();
        let timeout = self.options.timeout;
        let max_results = self.options.max_results;
        let max_body = self.options.max_response_body_size;

        let (tx, rx) = mpsc::channel::<SubResult>(256);

        let stats_handle = tokio::spawn(async move {
            let mut total_stats = HashMap::new();
            let mut discovered_hosts = HashSet::new();

            let mut rx1 = agent
                .clone()
                .enumerate_subdomains(
                    domain.clone(),
                    proxy.clone(),
                    limiter.clone(),
                    timeout,
                    max_enum_time,
                    max_results,
                    max_body,
                )
                .await;

            while let Some(res) = rx1.recv().await {
                if rec_zones > 0 && res.kind == ResultType::Subdomain {
                    let sub = source_subdomain(&res.value);
                    if sub.ends_with(&format!(".{domain}")) {
                        discovered_hosts.insert(sub);
                    }
                }
                if tx.send(res).await.is_err() {
                    break;
                }
            }
            add_statistics(&mut total_stats, agent.get_statistics());

            if let Some(rec_agent) = rec_agent {
                for zone in busiest_zones(&domain, &discovered_hosts, rec_zones) {
                    logger::info(&format!("Enumerating subdomains for sub-zone {zone}"));
                    let mut rx_zone = rec_agent
                        .clone()
                        .enumerate_subdomains(
                            zone,
                            proxy.clone(),
                            limiter.clone(),
                            timeout,
                            max_enum_time,
                            max_results,
                            max_body,
                        )
                        .await;
                    while let Some(res) = rx_zone.recv().await {
                        if tx.send(res).await.is_err() {
                            break;
                        }
                    }
                    add_statistics(&mut total_stats, rec_agent.get_statistics());
                }
            }

            total_stats
        });

        (rx, stats_handle)
    }
}

pub fn busiest_zones(domain: &str, hosts: &HashSet<String>, limit: usize) -> Vec<String> {
    let suffix = format!(".{domain}");
    let mut counts: HashMap<String, usize> = HashMap::new();

    for host in hosts {
        if !is_valid_subdomain(host) {
            continue;
        }
        let Some(prefix) = host.strip_suffix(&suffix) else {
            continue;
        };
        let labels: Vec<&str> = prefix.split('.').collect();
        for i in 1..labels.len() {
            if labels[i..].iter().any(|l| l.starts_with('_')) {
                continue;
            }
            let zone = format!("{}.{domain}", labels[i..].join("."));
            *counts.entry(zone).or_insert(0) += 1;
        }
    }

    let mut zones: Vec<String> = counts.keys().cloned().collect();
    zones.sort_by(|a, b| {
        counts[b]
            .cmp(&counts[a])
            .then_with(|| a.len().cmp(&b.len()))
            .then_with(|| a.cmp(b))
    });

    let mut chosen: Vec<String> = Vec::new();
    for zone in zones {
        if chosen.len() == limit || counts[&zone] < MIN_ZONE_HOSTS {
            break;
        }
        if !chosen
            .iter()
            .any(|parent| zone.ends_with(&format!(".{parent}")))
        {
            chosen.push(zone);
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_busiest_zones() {
        let mut hosts = HashSet::new();
        for i in 0..12 {
            hosts.insert(format!("h{i}.dev.example.com"));
        }
        for i in 0..10 {
            hosts.insert(format!("h{i}.api.dev.example.com"));
        }
        for i in 0..5 {
            hosts.insert(format!("h{i}.small.example.com"));
        }
        // dev.example.com has 22 hosts and is parent of api.dev.example.com,
        // so choosing dev.example.com suppresses its child zone.
        let zones = busiest_zones("example.com", &hosts, 2);
        assert_eq!(zones, vec!["dev.example.com"]);
    }
}
