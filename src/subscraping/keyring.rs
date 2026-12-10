//! API key rotation, ported from `keyring.go`.

use std::future::Future;
use std::sync::Mutex;

use anyhow::Result;
use rand::RngExt;

use super::session::{Response, StatusCodeError};

/// Hands out the API keys of one source run. It starts at a random key to
/// spread load, and moves on when a response shows the current key was
/// rejected (401, 403) or is out of quota (429).
pub struct KeyRing<T> {
    keys: Vec<T>,
    current: Mutex<usize>,
}

/// Lets blank string keys be dropped while keeping the ring generic.
pub trait KeyValue: Clone + Default {
    fn is_blank(&self) -> bool {
        false
    }
}

impl KeyValue for String {
    fn is_blank(&self) -> bool {
        self.is_empty()
    }
}

impl KeyValue for (String, String) {
    fn is_blank(&self) -> bool {
        self.0.is_empty() && self.1.is_empty()
    }
}

impl<T: KeyValue> KeyRing<T> {
    pub fn new(keys: Vec<T>) -> Self {
        let kept: Vec<T> = keys.into_iter().filter(|k| !k.is_blank()).collect();
        let start = if kept.is_empty() { 0 } else { rand::rng().random_range(0..kept.len()) };
        Self { keys: kept, current: Mutex::new(start) }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// The current key, or the default value when the ring is empty.
    pub fn key(&self) -> T {
        let cur = *self.current.lock().unwrap();
        self.keys.get(cur).cloned().unwrap_or_default()
    }

    /// Sends `request` with the current key, moving to the next key on every
    /// rejection (each key is tried at most once). The key that worked stays
    /// current so later pages reuse it. An empty ring sends one request with
    /// the default key, for sources whose key is optional.
    pub async fn run<F, Fut>(&self, mut request: F) -> Result<Response>
    where
        F: FnMut(T) -> Fut,
        Fut: Future<Output = Result<Response>>,
    {
        if self.keys.is_empty() {
            return request(T::default()).await;
        }
        let start = *self.current.lock().unwrap();
        let mut used = start;
        let mut attempt = 1;
        loop {
            let resp = request(self.keys[used].clone()).await;
            let rejected = match &resp {
                Err(e) => e.downcast_ref::<StatusCodeError>().is_some_and(|s| key_rejected(s.status)),
                Ok(_) => false,
            };
            if !rejected || attempt == self.keys.len() {
                if used != start {
                    *self.current.lock().unwrap() = used;
                }
                return resp;
            }
            let previous = used;
            used = (used + 1) % self.keys.len();
            let mut cur = self.current.lock().unwrap();
            if *cur == previous {
                *cur = used;
            }
            drop(cur);
            attempt += 1;
        }
    }
}

pub fn key_rejected(status: u16) -> bool {
    matches!(status, 401 | 403 | 429)
}
