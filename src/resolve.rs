//! Active DNS resolution and wildcard filtering, ported from `pkg/resolve`.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::{Resolver as HickoryResolver, TokioResolver};
use rand::RngExt;
use tokio::sync::{mpsc, Semaphore};

const MAX_WILDCARD_CHECKS: usize = 3;

pub const DEFAULT_RESOLVERS: &[&str] = &[
    "1.1.1.1:53",
    "1.0.0.1:53",
    "8.8.8.8:53",
    "8.8.4.4:53",
    "9.9.9.9:53",
    "9.9.9.10:53",
    "77.88.8.8:53",
    "77.88.8.1:53",
    "208.67.222.222:53",
    "208.67.220.220:53",
];

#[derive(Debug, Clone)]
pub struct HostEntry {
    pub host: String,
    pub source: String,
    pub wildcard_certificate: bool,
}

#[derive(Debug, Clone)]
pub enum ResolveResult {
    Subdomain {
        host: String,
        ip: String,
        source: String,
        wildcard_certificate: bool,
    },
    Error(String),
}

#[derive(Clone)]
pub struct Resolver {
    dns: Arc<TokioResolver>,
    lookup_slots: Option<Arc<Semaphore>>,
}

impl Resolver {
    pub fn new(resolvers: &[String]) -> Result<Self> {
        let mut name_servers = Vec::new();
        for entry in resolvers {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Ok(sock) = entry.parse::<SocketAddr>() {
                let mut ns = NameServerConfig::udp_and_tcp(sock.ip());
                for conn in &mut ns.connections {
                    conn.port = sock.port();
                }
                name_servers.push(ns);
            } else if let Ok(ip) = entry.parse::<IpAddr>() {
                name_servers.push(NameServerConfig::udp_and_tcp(ip));
            }
        }
        if name_servers.is_empty() {
            for r in DEFAULT_RESOLVERS {
                if let Ok(sock) = r.parse::<SocketAddr>() {
                    name_servers.push(NameServerConfig::udp_and_tcp(sock.ip()));
                }
            }
        }

        let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);
        let mut builder =
            HickoryResolver::builder_with_config(config, TokioRuntimeProvider::default());
        let opts: &mut ResolverOpts = builder.options_mut();
        opts.attempts = 5;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.use_hosts_file = ResolveHosts::Never;
        let dns = builder
            .build()
            .map_err(|e| anyhow!("failed to build DNS resolver: {e}"))?;
        Ok(Self {
            dns: Arc::new(dns),
            lookup_slots: None,
        })
    }

    pub fn with_concurrency_limit(&self, limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            dns: self.dns.clone(),
            lookup_slots: Some(Arc::new(Semaphore::new(limit))),
        }
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<String>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip.to_string()]);
        }
        let _permit = match &self.lookup_slots {
            Some(sem) => Some(sem.acquire().await.map_err(|_| anyhow!("resolver closed"))?),
            None => None,
        };
        let lookup = self
            .dns
            .lookup_ip(host)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let ips: Vec<String> = lookup.iter().map(|ip| ip.to_string()).collect();
        if ips.is_empty() {
            Err(anyhow!("no ips found"))
        } else {
            Ok(ips)
        }
    }

    pub async fn init_wildcards(&self, domain: &str) -> Result<HashSet<String>> {
        let mut wildcard_ips = HashSet::new();
        for _ in 0..MAX_WILDCARD_CHECKS {
            let label = random_label();
            let probe = format!("{label}.{domain}");
            match self.lookup(&probe).await {
                Ok(ips) if !ips.is_empty() => {
                    wildcard_ips.extend(ips);
                }
                _ => {
                    return Err(anyhow!("{domain} is not a wildcard domain"));
                }
            }
        }
        Ok(wildcard_ips)
    }

    pub fn spawn_pool(
        &self,
        workers: usize,
        remove_wildcard: bool,
        wildcard_ips: Arc<HashSet<String>>,
    ) -> (mpsc::Sender<HostEntry>, mpsc::Receiver<ResolveResult>) {
        let workers = workers.max(1);
        let (task_tx, task_rx) = mpsc::channel::<HostEntry>(workers * 4);
        let (res_tx, res_rx) = mpsc::channel::<ResolveResult>(workers * 4);
        let task_rx = Arc::new(tokio::sync::Mutex::new(task_rx));
        let resolver = self.clone();

        tokio::spawn(async move {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let rx = task_rx.clone();
                let tx = res_tx.clone();
                let res = resolver.clone();
                let wc = wildcard_ips.clone();
                handles.push(tokio::spawn(async move {
                    loop {
                        let task = {
                            let mut guard = rx.lock().await;
                            guard.recv().await
                        };
                        let Some(task) = task else {
                            break;
                        };
                        if !remove_wildcard {
                            let _ = tx
                                .send(ResolveResult::Subdomain {
                                    host: task.host,
                                    ip: String::new(),
                                    source: task.source,
                                    wildcard_certificate: task.wildcard_certificate,
                                })
                                .await;
                            continue;
                        }
                        match res.lookup(&task.host).await {
                            Ok(ips) => {
                                if ips.is_empty() {
                                    continue;
                                }
                                let is_wildcard = ips.iter().any(|ip| wc.contains(ip));
                                if !is_wildcard {
                                    let _ = tx
                                        .send(ResolveResult::Subdomain {
                                            host: task.host,
                                            ip: ips[0].clone(),
                                            source: task.source,
                                            wildcard_certificate: task.wildcard_certificate,
                                        })
                                        .await;
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(ResolveResult::Error(e.to_string())).await;
                            }
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        });

        (task_tx, res_rx)
    }
}

fn random_label() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..20)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())] as char)
        .collect()
}
