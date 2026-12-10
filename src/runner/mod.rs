//! Core runner coordinating passive enumeration, active DNS resolution,
//! filtering and output, ported from `pkg/runner/runner.go` and `enumerate.go`.

pub mod config;
pub mod keys;
pub mod options;
pub mod outputter;
pub mod recursion;
pub mod stats;
pub mod util;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result};
use regex::Regex;
use tokio::sync::mpsc;

use crate::logger;
use crate::passive::Agent;
use crate::resolve::{HostEntry, ResolveResult, Resolver, DEFAULT_RESOLVERS};
use crate::subscraping::ratelimit::{parse_rate_map, Rate, RateLimiter};
use crate::subscraping::ResultType;

use config::{default_provider_config_location, load_provider_config};
use options::{configure_output, Options};
use outputter::OutputWriter;
use stats::{format_duration, print_statistics};
use util::{
    compile_filters, is_valid_subdomain, load_from_file, normalize_subdomain, preprocess_domain,
    source_subdomain, strip_wildcard_prefix,
};

pub struct Runner {
    pub options: Options,
    pub provider_keys: HashMap<String, Vec<String>>,
    pub resolver: Resolver,
    pub rate_limits: HashMap<String, Rate>,
    pub match_regexes: Option<Vec<Regex>>,
    pub filter_regexes: Vec<Regex>,
}

impl Runner {
    pub fn new(options: Options) -> Result<Self> {
        configure_output(&options);

        let match_regexes = if options.r#match.is_empty() && options.match_regex.is_empty() {
            None
        } else {
            Some(compile_filters(
                "match",
                &options.r#match,
                &options.match_regex,
            )?)
        };
        let filter_regexes = compile_filters("filter", &options.filter, &options.filter_regex)?;

        let provider_keys = load_providers(&options);
        let resolver = build_resolver(&options)?;
        let rate_limits = parse_rate_map(&options.rate_limits)?;

        Ok(Self {
            options,
            provider_keys,
            resolver,
            rate_limits,
            match_regexes,
            filter_regexes,
        })
    }

    pub fn new_passive_agent(&self) -> Agent {
        Agent::new(
            &self.options.sources,
            &self.options.exclude_sources,
            self.options.all,
            self.options.only_recursive,
            &self.provider_keys,
        )
    }

    pub async fn run_enumeration(&self) -> Result<()> {
        if self.options.check_keys {
            let mut file: Option<File> = if !self.options.output_file.is_empty() {
                Some(OutputWriter::new(self.options.json).create_file(&self.options.output_file, false)?)
            } else {
                None
            };
            let mut buf = Vec::new();
            self.check_keys(&mut buf).await?;
            io::stdout().write_all(&buf)?;
            io::stdout().flush()?;
            if let Some(ref mut f) = file {
                f.write_all(&buf)?;
                f.flush()?;
            }
            return Ok(());
        }

        let domains = self.collect_input_domains()?;
        self.enumerate_domains(domains).await
    }

    fn collect_input_domains(&self) -> Result<Vec<String>> {
        let mut raw_lines = Vec::new();
        if !self.options.domain.is_empty() {
            raw_lines.extend(self.options.domain.clone());
        } else if !self.options.domains_file.is_empty() {
            let f = File::open(&self.options.domains_file)
                .with_context(|| format!("could not open {}", self.options.domains_file))?;
            for line in BufReader::new(f).lines() {
                raw_lines.push(line?);
            }
        } else if self.options.stdin {
            let stdin = io::stdin();
            for line in stdin.lock().lines() {
                raw_lines.push(line?);
            }
        }

        let ip_re = Regex::new(r"^([0-9.]+)$").unwrap();
        let mut out = Vec::new();
        for line in raw_lines {
            let d = strip_wildcard_prefix(&preprocess_domain(&line));
            if d.is_empty() {
                continue;
            }
            if self.options.exclude_ips && ip_re.is_match(&d) {
                continue;
            }
            out.push(d);
        }
        Ok(out)
    }

    async fn enumerate_domains(self: &Self, domains: Vec<String>) -> Result<()> {
        let workers = self.options.threads.max(1);
        let base_agent = self.new_passive_agent();
        let shared_limiter = base_agent.build_rate_limiter(self.options.rate_limit, &self.rate_limits);
        let resolver = if self.options.remove_wildcard {
            self.resolver.with_concurrency_limit(workers)
        } else {
            self.resolver.clone()
        };

        let output_mu = Arc::new(Mutex::new(()));
        let mut shared_file: Option<Arc<Mutex<File>>> = None;
        let domain_output = self.options.output_file.is_empty();

        if !self.options.output_file.is_empty() && !domains.is_empty() {
            let f = OutputWriter::new(self.options.json)
                .create_file(&self.options.output_file, true)?;
            shared_file = Some(Arc::new(Mutex::new(f)));
        } else if self.options.output_file.is_empty()
            && !self.options.output_directory.is_empty()
        {
            fs::create_dir_all(&self.options.output_directory)?;
        }

        let (tx, rx) = mpsc::channel::<String>(workers * 2);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let rx_c = rx.clone();
            let limiter_c = shared_limiter.clone();
            let resolver_c = resolver.clone();
            let out_mu_c = output_mu.clone();
            let shared_file_c = shared_file.clone();
            let opts = self.options.clone();
            let prov = self.provider_keys.clone();
            let rls = self.rate_limits.clone();
            let m_re = self.match_regexes.clone();
            let f_re = self.filter_regexes.clone();

            handles.push(tokio::spawn(async move {
                let worker = Runner {
                    options: opts,
                    provider_keys: prov,
                    resolver: resolver_c,
                    rate_limits: rls,
                    match_regexes: m_re,
                    filter_regexes: f_re,
                };
                loop {
                    let dom = {
                        let mut guard = rx_c.lock().await;
                        guard.recv().await
                    };
                    let Some(dom) = dom else {
                        break;
                    };
                    worker
                        .enumerate_single_domain(
                            &dom,
                            Some(limiter_c.clone()),
                            out_mu_c.clone(),
                            shared_file_c.clone(),
                            domain_output,
                        )
                        .await?;
                }
                Ok::<(), anyhow::Error>(())
            }));
        }

        for d in domains {
            tx.send(d).await?;
        }
        drop(tx);

        for h in handles {
            h.await??;
        }
        Ok(())
    }

    pub async fn enumerate_single_domain(
        &self,
        domain: &str,
        shared_limiter: Option<Arc<RateLimiter>>,
        output_mu: Arc<Mutex<()>>,
        shared_file: Option<Arc<Mutex<File>>>,
        domain_output: bool,
    ) -> Result<()> {
        logger::info(&format!("Enumerating subdomains for {domain}"));

        let wildcard_ips = if self.options.remove_wildcard {
            match self.resolver.init_wildcards(domain).await {
                Ok(ips) => Arc::new(ips),
                Err(e) => {
                    logger::warning(&format!("Could not get wildcards for domain {domain}: {e}"));
                    Arc::new(HashSet::new())
                }
            }
        } else {
            Arc::new(HashSet::new())
        };

        let pool = if self.options.remove_wildcard {
            Some(self.resolver.spawn_pool(
                self.options.threads.max(1),
                true,
                wildcard_ips,
            ))
        } else {
            None
        };
        let (task_tx, res_rx) = match pool {
            Some((tx, rx)) => (Some(tx), Some(rx)),
            None => (None, None),
        };

        let start = Instant::now();
        let (mut passive_rx, stats_handle) =
            self.enumerate_domain_passive(domain, shared_limiter);

        let stream = !self.options.json
            && !self.options.capture_sources
            && !self.options.remove_wildcard
            && !self.options.host_ip;

        let norm_domain_suffix = format!(".{}", normalize_subdomain(domain));

        let resolver_task = tokio::spawn(async move {
            let mut found = HashMap::new();
            if let Some(mut rx) = res_rx {
                while let Some(res) = rx.recv().await {
                    match res {
                        ResolveResult::Error(error) => {
                            logger::warning(&format!("Could not resolve host: {error}"));
                        }
                        ResolveResult::Subdomain {
                            ref host,
                            ..
                        } => {
                            found.entry(host.clone()).or_insert(res);
                        }
                    }
                }
            }
            found
        });

        let mut unique_map: HashMap<String, HostEntry> = HashMap::new();
        let mut source_map: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut skipped_counts: HashMap<String, usize> = HashMap::new();

        while let Some(result) = passive_rx.recv().await {
            match result.kind {
                ResultType::Error => {
                    let err = result.error.as_deref().unwrap_or("unknown error");
                    logger::warning(&format!(
                        "Encountered an error with source {}: {err}",
                        result.source
                    ));
                }
                ResultType::Subdomain => {
                    let value = normalize_subdomain(&result.value);
                    let subdomain = source_subdomain(&result.value);
                    let is_wildcard = value.contains(&format!("*.{subdomain}"));
                    if !subdomain.ends_with(&norm_domain_suffix) || !is_valid_subdomain(&subdomain) {
                        *skipped_counts.entry(result.source.to_string()).or_insert(0) += 1;
                        continue;
                    }
                    if !self.filter_and_match(&subdomain) {
                        continue;
                    }
                    let srcs = source_map.entry(subdomain.clone()).or_default();
                    if srcs.insert(result.source.to_string()) {
                        logger::verbose(&format!("[{}] {}", result.source, subdomain));
                    }
                    if let Some(existing) = unique_map.get_mut(&subdomain) {
                        *skipped_counts.entry(result.source.to_string()).or_insert(0) += 1;
                        if !existing.wildcard_certificate && is_wildcard {
                            existing.wildcard_certificate = true;
                        }
                        continue;
                    }
                    let entry = HostEntry {
                        host: subdomain.clone(),
                        source: result.source.to_string(),
                        wildcard_certificate: is_wildcard,
                    };
                    unique_map.insert(subdomain, entry.clone());

                    if stream {
                        let _g = output_mu.lock().unwrap();
                        let mut stdout = io::stdout().lock();
                        writeln!(stdout, "{}", entry.host)?;
                        stdout.flush()?;
                        if let Some(ref f) = shared_file {
                            let mut f = f.lock().unwrap();
                            writeln!(f, "{}", entry.host)?;
                        }
                    }

                    if let Some(ref tx) = task_tx {
                        let _ = tx.send(entry).await;
                    }
                }
            }
        }
        drop(task_tx);

        let mut found_results = resolver_task.await?;
        let mut statistics = stats_handle.await?;

        if self.options.remove_wildcard {
            for (host, res) in found_results.iter_mut() {
                if let ResolveResult::Subdomain {
                    wildcard_certificate,
                    ..
                } = res
                {
                    if unique_map
                        .get(host)
                        .is_some_and(|e| e.wildcard_certificate)
                    {
                        *wildcard_certificate = true;
                    }
                }
            }
        }

        let mut per_domain_file: Option<File> = None;
        if domain_output {
            let mut filename = self.options.output_file.clone();
            let append = !filename.is_empty();
            if filename.is_empty() && !self.options.output_directory.is_empty() {
                let ext = if self.options.json { "json" } else { "txt" };
                filename = Path::new(&self.options.output_directory)
                    .join(format!("{domain}.{ext}"))
                    .to_string_lossy()
                    .into_owned();
            }
            if !filename.is_empty() {
                per_domain_file = Some(
                    OutputWriter::new(self.options.json).create_file(&filename, append)?,
                );
            }
        }

        let writer = OutputWriter::new(self.options.json);
        let write_target = |w: &mut dyn Write| -> Result<()> {
            if self.options.host_ip {
                writer.write_host_ip(domain, &found_results, w)
            } else if self.options.remove_wildcard {
                writer.write_host_no_wildcard(domain, &found_results, w)
            } else if self.options.capture_sources {
                writer.write_source_host_entries(domain, &source_map, &unique_map, w)
            } else {
                writer.write_host(domain, &unique_map, w)
            }
        };

        {
            let _g = output_mu.lock().unwrap();
            if !stream {
                let mut stdout = io::stdout().lock();
                write_target(&mut stdout)?;
                if let Some(ref f) = shared_file {
                    let mut guard = f.lock().unwrap();
                    write_target(&mut *guard)?;
                }
            }
            if let Some(ref mut f) = per_domain_file {
                write_target(f)?;
                f.flush()?;
            }
        }

        let count = if self.options.remove_wildcard {
            found_results.len()
        } else {
            unique_map.len()
        };
        logger::info(&format!(
            "Found {count} subdomains for {domain} in {}",
            format_duration(start.elapsed())
        ));

        if self.options.statistics {
            logger::info(&format!("Printing source statistics for {domain}"));
            for (src, skipped) in skipped_counts {
                if let Some(st) = statistics.get_mut(&src) {
                    st.results = st.results.saturating_sub(skipped);
                }
            }
            print_statistics(&statistics);
        }

        Ok(())
    }

    fn filter_and_match(&self, subdomain: &str) -> bool {
        for f in &self.filter_regexes {
            if f.is_match(subdomain) {
                return false;
            }
        }
        if let Some(ref matches) = self.match_regexes {
            return matches.iter().any(|m| m.is_match(subdomain));
        }
        true
    }
}

fn load_providers(options: &Options) -> HashMap<String, Vec<String>> {
    let default_pc = default_provider_config_location();
    let path = if options.provider_config.exists() {
        logger::info(&format!(
            "Loading provider config from {}",
            options.provider_config.display()
        ));
        &options.provider_config
    } else {
        logger::info(&format!(
            "Loading provider config from the default location: {}",
            default_pc.display()
        ));
        &default_pc
    };
    if !path.exists() {
        return HashMap::new();
    }
    match load_provider_config(path) {
        Ok(map) => map,
        Err(e) => {
            logger::error(&format!("Could not read providers from {}: {e}", path.display()));
            HashMap::new()
        }
    }
}

fn build_resolver(options: &Options) -> Result<Resolver> {
    let mut resolvers = Vec::new();
    if !options.resolver_list.is_empty() {
        resolvers.extend(load_from_file(&options.resolver_list)?);
    }
    if !options.resolvers.is_empty() {
        resolvers.extend(options.resolvers.clone());
    } else if resolvers.is_empty() {
        resolvers.extend(DEFAULT_RESOLVERS.iter().map(|s| (*s).to_string()));
    }
    for r in &mut resolvers {
        if !r.contains(':') {
            r.push_str(":53");
        }
    }
    Resolver::new(&resolvers)
}
