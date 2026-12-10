//! Core scraping abstractions, ported from `pkg/subscraping` of the Go
//! subfinder: the `Source` contract, per-run statistics, the HTTP session,
//! the API key ring and the subdomain extractor.

pub mod archive;
pub mod extractor;
pub mod keyring;
pub mod ratelimit;
pub mod session;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;

pub use keyring::KeyRing;
pub use session::{Response, Session, StatusCodeError};

/// Separator used by sources that need a two-part key (`id:secret`).
pub const MULTIPLE_KEY_PARTS_LENGTH: usize = 2;

/// Whether a source needs an API key to work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRequirement {
    NoKey,
    RequiredKey,
    OptionalKey,
}

impl KeyRequirement {
    pub fn label(self) -> &'static str {
        match self {
            KeyRequirement::NoKey => "none",
            KeyRequirement::RequiredKey => "required",
            KeyRequirement::OptionalKey => "optional",
        }
    }
}

/// Kind of a result emitted by a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultType {
    Subdomain,
    Error,
}

/// One item produced by a source.
#[derive(Debug, Clone)]
pub struct SubResult {
    pub source: &'static str,
    pub kind: ResultType,
    pub value: String,
    pub error: Option<String>,
    /// HTTP status of the failed request, when the error came from one.
    pub status: Option<u16>,
}

/// Per-source run statistics.
#[derive(Debug, Clone, Default)]
pub struct Statistics {
    pub time_taken: Duration,
    pub requests: usize,
    pub errors: usize,
    pub results: usize,
    pub skipped: bool,
}

/// The emitting side handed to a source run. It owns the statistics so that
/// every source counts requests, errors and results the same way, and it
/// centrally enforces `-max-results`.
#[derive(Clone)]
pub struct Emitter {
    source: &'static str,
    tx: mpsc::Sender<SubResult>,
    stats: Arc<Mutex<Statistics>>,
    max_results: usize,
    emitted: Arc<AtomicUsize>,
}

impl Emitter {
    pub fn new(
        source: &'static str,
        tx: mpsc::Sender<SubResult>,
        stats: Arc<Mutex<Statistics>>,
        max_results: usize,
    ) -> Self {
        Self { source, tx, stats, max_results, emitted: Arc::new(AtomicUsize::new(0)) }
    }

    /// Emits one subdomain. Returns `false` when the source must stop: the
    /// receiver is gone (cancelled) or the per-source result limit is reached.
    pub async fn subdomain(&self, value: impl Into<String>) -> bool {
        if self.limit_reached() {
            return false;
        }
        let result = SubResult {
            source: self.source,
            kind: ResultType::Subdomain,
            value: value.into(),
            error: None,
            status: None,
        };
        if self.tx.send(result).await.is_err() {
            return false;
        }
        self.stats.lock().unwrap().results += 1;
        let n = self.emitted.fetch_add(1, Ordering::SeqCst) + 1;
        !(self.max_results > 0 && n >= self.max_results)
    }

    /// Emits an error and counts it.
    pub async fn error(&self, err: impl std::fmt::Display) {
        self.stats.lock().unwrap().errors += 1;
        let _ = self
            .tx
            .send(SubResult {
                source: self.source,
                kind: ResultType::Error,
                value: String::new(),
                error: Some(err.to_string()),
                status: None,
            })
            .await;
    }

    /// Emits an `anyhow` error, preserving the HTTP status when present.
    pub async fn fail(&self, err: &anyhow::Error) {
        self.stats.lock().unwrap().errors += 1;
        let status = err.downcast_ref::<StatusCodeError>().map(|e| e.status);
        let _ = self
            .tx
            .send(SubResult {
                source: self.source,
                kind: ResultType::Error,
                value: String::new(),
                error: Some(format!("{err:#}")),
                status,
            })
            .await;
    }

    /// Counts one outgoing request.
    pub fn request(&self) {
        self.stats.lock().unwrap().requests += 1;
    }

    /// Marks the source as skipped (typically: no API key configured).
    pub fn skip(&self) {
        self.stats.lock().unwrap().skipped = true;
    }

    /// Whether `-max-results` has been reached for this source.
    pub fn limit_reached(&self) -> bool {
        self.max_results > 0 && self.emitted.load(Ordering::SeqCst) >= self.max_results
    }

    /// Configured per-source result limit (0 = unlimited).
    pub fn max_results(&self) -> usize {
        self.max_results
    }

    /// Whether the consumer stopped listening.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn source(&self) -> &'static str {
        self.source
    }
}

/// Everything a source needs for one run.
pub struct SourceCtx {
    pub domain: String,
    pub session: Arc<Session>,
    pub keys: Vec<String>,
    pub out: Emitter,
}

impl SourceCtx {
    /// Name of the running source (for HTTP rate-limit accounting).
    pub fn name(&self) -> &'static str {
        self.out.source()
    }
}

/// A passive subdomain data source.
#[async_trait]
pub trait Source: Send + Sync {
    /// Canonical lower-case name, as used by `-s`, `-es` and the provider config.
    fn name(&self) -> &'static str;
    /// Whether the source is used when no `-s` and no `-all` is given.
    fn is_default(&self) -> bool;
    /// Whether the source can enumerate a sub-zone (`a.example.com`) directly.
    fn has_recursive_support(&self) -> bool;
    /// Whether an API key is needed.
    fn key_requirement(&self) -> KeyRequirement;
    /// Runs the source for `ctx.domain`, emitting results through `ctx.out`.
    async fn run(&self, ctx: SourceCtx);
}

/// Picks a random element, like Go's `subscraping.PickRandom`.
#[allow(dead_code)]
pub fn pick_random<T: Clone>(values: &[T]) -> Option<T> {
    use rand::seq::IndexedRandom;
    values.choose(&mut rand::rng()).cloned()
}

/// Splits `a:b` keys into pairs; malformed entries are dropped, like Go's
/// `subscraping.CreateApiKeys`.
pub fn create_multipart_keys(keys: &[String]) -> Vec<(String, String)> {
    keys.iter()
        .filter_map(|k| {
            let parts: Vec<&str> = k.split(':').collect();
            if parts.len() == MULTIPLE_KEY_PARTS_LENGTH {
                Some((parts[0].to_string(), parts[1].to_string()))
            } else {
                None
            }
        })
        .collect()
}
