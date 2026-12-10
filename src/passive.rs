//! Passive enumeration agent, ported from `pkg/passive`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use crate::logger;
use crate::sources;
use crate::subscraping::ratelimit::{Rate, RateLimiter};
use crate::subscraping::{
    Emitter, KeyRequirement, Session, Source, SourceCtx, Statistics, SubResult,
};

pub struct Agent {
    sources: Vec<Box<dyn Source>>,
    keys: HashMap<String, Vec<String>>,
    stats: Arc<Mutex<HashMap<String, Arc<Mutex<Statistics>>>>>,
}

impl Agent {
    pub fn new(
        source_names: &[String],
        excluded_names: &[String],
        use_all: bool,
        only_recursive: bool,
        provider_keys: &HashMap<String, Vec<String>>,
    ) -> Self {
        let available = sources::all_sources();
        let mut by_name: HashMap<String, Box<dyn Source>> = available
            .into_iter()
            .map(|s| (s.name().to_lowercase(), s))
            .collect();

        let mut selected: HashMap<String, Box<dyn Source>> = HashMap::new();
        if use_all {
            selected = by_name;
        } else if !source_names.is_empty() {
            for name in source_names {
                let key = name.trim().to_lowercase();
                if key.is_empty() {
                    continue;
                }
                if let Some(src) = by_name.remove(&key) {
                    selected.insert(key, src);
                } else {
                    logger::warning(&format!("There is no source with the name: {name}"));
                }
            }
        } else {
            let keys: Vec<String> = by_name
                .iter()
                .filter(|(_, s)| s.is_default())
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some(src) = by_name.remove(&k) {
                    selected.insert(k, src);
                }
            }
        }

        for ex in excluded_names {
            selected.remove(&ex.trim().to_lowercase());
        }

        if only_recursive {
            selected.retain(|_, s| s.has_recursive_support());
        }

        if selected.is_empty() {
            logger::fatal("No sources selected for this search");
        }

        let mut names: Vec<String> = selected.keys().cloned().collect();
        names.sort();
        logger::debug(&format!("Selected source(s) for this search: {}", names.join(", ")));

        let mut ordered: Vec<Box<dyn Source>> = Vec::with_capacity(names.len());
        let mut keys = HashMap::new();
        for name in names {
            if let Some(src) = selected.remove(&name) {
                let mut src_keys = provider_keys.get(&name).cloned().unwrap_or_default();
                let req = src.key_requirement();
                if matches!(req, KeyRequirement::RequiredKey | KeyRequirement::OptionalKey) {
                    let env_name = format!("{}_API_KEY", src.name().to_uppercase());
                    if let Ok(val) = std::env::var(&env_name) {
                        if !val.is_empty() {
                            src_keys = vec![val];
                        }
                    }
                }
                keys.insert(name, src_keys);
                ordered.push(src);
            }
        }

        Self {
            sources: ordered,
            keys,
            stats: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn recursive_only(self) -> Self {
        let sources: Vec<Box<dyn Source>> = self
            .sources
            .into_iter()
            .filter(|s| s.has_recursive_support())
            .collect();
        Self {
            sources,
            keys: self.keys,
            stats: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn source_names(&self) -> Vec<&'static str> {
        self.sources.iter().map(|s| s.name()).collect()
    }

    pub fn build_rate_limiter(&self, global: u64, custom: &HashMap<String, Rate>) -> Arc<RateLimiter> {
        let names = self.source_names();
        Arc::new(RateLimiter::build(&names, global, custom))
    }

    pub fn get_statistics(&self) -> HashMap<String, Statistics> {
        let guard = self.stats.lock().unwrap();
        guard
            .iter()
            .map(|(k, v)| (k.clone(), v.lock().unwrap().clone()))
            .collect()
    }

    pub async fn enumerate_subdomains(
        self: Arc<Self>,
        domain: String,
        proxy: String,
        limiter: Arc<RateLimiter>,
        timeout_secs: u64,
        max_enum_time: Duration,
        max_results: usize,
        max_response_body_size: usize,
    ) -> mpsc::Receiver<SubResult> {
        let (tx, rx) = mpsc::channel::<SubResult>(256);
        let session = match Session::new(
            &domain,
            &proxy,
            limiter,
            timeout_secs,
            max_results,
            max_response_body_size,
        ) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let err_msg = format!("could not init passive session for {domain}: {e}");
                tokio::spawn(async move {
                    let _ = tx
                        .send(SubResult {
                            source: "",
                            kind: crate::subscraping::ResultType::Error,
                            value: String::new(),
                            error: Some(err_msg),
                            status: None,
                        })
                        .await;
                });
                return rx;
            }
        };

        {
            let mut st_map = self.stats.lock().unwrap();
            st_map.clear();
            for s in &self.sources {
                st_map.insert(
                    s.name().to_string(),
                    Arc::new(Mutex::new(Statistics::default())),
                );
            }
        }

        let agent = self.clone();
        tokio::spawn(async move {
            let mut set = tokio::task::JoinSet::new();
            for idx in 0..agent.sources.len() {
                let agent_ref = agent.clone();
                let domain_c = domain.clone();
                let session_c = session.clone();
                let tx_c = tx.clone();
                let src_name = agent.sources[idx].name();
                let keys = agent
                    .keys
                    .get(&src_name.to_lowercase())
                    .cloned()
                    .unwrap_or_default();
                let stats_arc = {
                    let map = agent.stats.lock().unwrap();
                    map.get(src_name).cloned().unwrap()
                };
                set.spawn(async move {
                    let start = Instant::now();
                    let out = Emitter::new(src_name, tx_c, stats_arc.clone(), max_results);
                    let ctx = SourceCtx {
                        domain: domain_c,
                        session: session_c,
                        keys,
                        out,
                    };
                    agent_ref.sources[idx].run(ctx).await;
                    stats_arc.lock().unwrap().time_taken = start.elapsed();
                });
            }
            drop(tx);

            let _ = tokio::time::timeout(max_enum_time, async {
                while set.join_next().await.is_some() {}
            })
            .await;
            set.abort_all();
        });

        rx
    }
}
