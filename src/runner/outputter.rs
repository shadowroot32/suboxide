//! Output formatting (plain, JSONL, host:ip, collect-sources), ported from
//! `pkg/runner/outputter.go`.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::Result;
use serde::Serialize;

use crate::resolve::{HostEntry, ResolveResult};

#[derive(Serialize)]
struct JsonSourceResult<'a> {
    host: &'a str,
    input: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    wildcard_certificate: bool,
}

#[derive(Serialize)]
struct JsonSourceIpResult<'a> {
    host: &'a str,
    ip: &'a str,
    input: &'a str,
    source: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    wildcard_certificate: bool,
}

#[derive(Serialize)]
struct JsonSourcesResult<'a> {
    host: &'a str,
    input: &'a str,
    sources: Vec<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    wildcard_certificate: bool,
}

pub struct OutputWriter {
    pub json: bool,
}

impl OutputWriter {
    pub fn new(json: bool) -> Self {
        Self { json }
    }

    pub fn create_file(&self, filename: &str, append: bool) -> Result<File> {
        if filename.is_empty() {
            anyhow::bail!("empty filename");
        }
        if let Some(parent) = Path::new(filename).parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = if append {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(filename)?
        } else {
            File::create(filename)?
        };
        Ok(file)
    }

    pub fn write_host_ip(
        &self,
        input: &str,
        results: &HashMap<String, ResolveResult>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let mut bw = BufWriter::new(writer);
        for res in results.values() {
            if let ResolveResult::Subdomain {
                host,
                ip,
                source,
                wildcard_certificate,
            } = res
            {
                if self.json {
                    let row = JsonSourceIpResult {
                        host,
                        ip,
                        input,
                        source,
                        wildcard_certificate: *wildcard_certificate,
                    };
                    serde_json::to_writer(&mut bw, &row)?;
                    bw.write_all(b"\n")?;
                } else {
                    writeln!(bw, "{host},{ip},{source}")?;
                }
            }
        }
        bw.flush()?;
        Ok(())
    }

    pub fn write_host_no_wildcard(
        &self,
        input: &str,
        results: &HashMap<String, ResolveResult>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let mut hosts = HashMap::new();
        for (k, res) in results {
            if let ResolveResult::Subdomain {
                host,
                source,
                wildcard_certificate,
                ..
            } = res
            {
                hosts.insert(
                    k.clone(),
                    HostEntry {
                        host: host.clone(),
                        source: source.clone(),
                        wildcard_certificate: *wildcard_certificate,
                    },
                );
            }
        }
        self.write_host(input, &hosts, writer)
    }

    pub fn write_host(
        &self,
        input: &str,
        results: &HashMap<String, HostEntry>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let mut bw = BufWriter::new(writer);
        for entry in results.values() {
            if self.json {
                let row = JsonSourceResult {
                    host: &entry.host,
                    input,
                    source: &entry.source,
                    wildcard_certificate: entry.wildcard_certificate,
                };
                serde_json::to_writer(&mut bw, &row)?;
                bw.write_all(b"\n")?;
            } else {
                writeln!(bw, "{}", entry.host)?;
            }
        }
        bw.flush()?;
        Ok(())
    }

    pub fn write_source_host_entries(
        &self,
        input: &str,
        source_map: &HashMap<String, BTreeSet<String>>,
        hosts: &HashMap<String, HostEntry>,
        writer: &mut dyn Write,
    ) -> Result<()> {
        let mut bw = BufWriter::new(writer);
        for (host, srcs) in source_map {
            if self.json {
                let sources: Vec<&str> = srcs.iter().map(String::as_str).collect();
                let wc = hosts.get(host).is_some_and(|h| h.wildcard_certificate);
                let row = JsonSourcesResult {
                    host,
                    input,
                    sources,
                    wildcard_certificate: wc,
                };
                serde_json::to_writer(&mut bw, &row)?;
                bw.write_all(b"\n")?;
            } else {
                let joined: Vec<&str> = srcs.iter().map(String::as_str).collect();
                writeln!(bw, "{host},[{}]", joined.join(","))?;
            }
        }
        bw.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_json_and_plain() {
        let mut map = HashMap::new();
        map.insert(
            "api.example.com".to_string(),
            HostEntry {
                host: "api.example.com".to_string(),
                source: "crtsh".to_string(),
                wildcard_certificate: true,
            },
        );
        let mut buf = Vec::new();
        OutputWriter::new(true)
            .write_host("example.com", &map, &mut buf)
            .unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains("\"host\":\"api.example.com\""));
        assert!(s.contains("\"wildcard_certificate\":true"));

        let mut sources = HashMap::new();
        let mut set = BTreeSet::new();
        set.insert("anubis".to_string());
        set.insert("crtsh".to_string());
        sources.insert("api.example.com".to_string(), set);
        let mut buf2 = Vec::new();
        OutputWriter::new(false)
            .write_source_host_entries("example.com", &sources, &map, &mut buf2)
            .unwrap();
        assert_eq!(String::from_utf8(buf2).unwrap(), "api.example.com,[anubis,crtsh]\n");
    }
}
