<div align="center">

# suboxide

**A fast, single-binary passive subdomain discovery tool written in Rust — drop-in compatible with `subfinder` `v2.17.0`.**

[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Sources](https://img.shields.io/badge/Passive%20Sources-50%2F50-38bdf8)](#source-coverage-5050)
[![Compatibility](https://img.shields.io/badge/CLI-subfinder%20v2.17.0-34d399)](#usage-examples)
[![Collaboration](https://img.shields.io/badge/Built%20With-ShadowRoot32%20%C3%97%20Antigravity-a78bfa)](#collaboration)

</div>

---

## Demo

> Click the preview below to watch the full **1080p MP4** demo video ([`assets/demo.mp4`](assets/demo.mp4)) directly on GitHub.  
> Recorded with [nilbuild/video-demo](https://github.com/nilbuild/video-demo).

<div align="center">
  <a href="assets/demo.mp4" title="Watch full 1080p MP4 demo video">
    <img src="assets/demo-preview.gif" alt="suboxide demo video preview" width="100%" />
  </a>
  <br />
  <sub>
    <strong>Full HD Video:</strong> <a href="assets/demo.mp4"><code>assets/demo.mp4</code></a> (1920×1080 MP4)
  </sub>
</div>

---

## Features

- **50/50 Passive Sources** — Full parity with `subfinder v2.17.0` `AllSources`, covering certificate transparency, web archives, DNS datasets, and threat intelligence APIs.
- **Drop-in CLI Compatibility** — Supports Go-style single-dash flags (`-dL`, `-oJ`, `-nW`, `-oI`, `-ck`, `-ls`, `-rz`, `-cs`, `-es`) alongside standard GNU `--long` flags.
- **Async Rust Engine** — Built on `tokio`, `reqwest` + `rustls` (HTTP/2, gzip/brotli/deflate, HTTP & SOCKS proxy), and per-provider rate limiting.
- **Active DNS & Wildcard Filtering** — Async A/AAAA resolution via `hickory-resolver` with automatic wildcard detection and concurrency-limited worker pools (`-nW` / `--active`, `-oI` / `--ip`).
- **Automation-First Output** — Plain text, CSV with IPs, or structured JSONL (`-oJ`) with source aggregation (`-cs`), glob/regex match & filter rules, and per-source statistics (`-stats`).
- **Flexible Configuration** — Reads `config.yaml` and `provider-config.yaml` with `$VAR` / `${VAR}` environment expansion, automatic API key rotation (`KeyRing`), and `<SOURCE>_API_KEY` overrides.

---

## Build & Install

### Prerequisites

- Rust toolchain (`rustup` / `cargo`, Rust 2024 edition)

### From Source

```bash
git clone https://github.com/ShadowRoot32/suboxide.git
cd suboxide

# Run unit tests
cargo test

# Build optimized release binary
cargo build --release

# Install globally to ~/.local/bin/suboxide
cargo install --path . --root ~/.local
```

Binary output: `target/release/suboxide` (or `~/.local/bin/suboxide` after install).

---

## Usage Examples

```bash
# Default passive subdomain enumeration
suboxide -d example.com

# Active DNS verification with IP output and per-source statistics
suboxide -d nmap.org -s hackertarget,crtsh -nW -oI -stats

# Stream JSONL output collecting all sources per subdomain (pipe to jq / httpx / nuclei)
suboxide -d nmap.org -s hackertarget -cs -oJ -silent

# Enumerate from a domain list and save per-domain results to a directory
suboxide -dL domains.txt -oD ./results -t 25

# Recursive enumeration on the top 3 busiest discovered sub-zones
suboxide -d example.com -rz 3

# List all 50 built-in passive sources
suboxide -ls

# Verify configured provider API keys
suboxide -ck
```

### Common Flags

| Flag | Long Flag | Description |
| :--- | :--- | :--- |
| `-d` | `--domain <DOMAIN>` | Target domain(s), comma-separated or repeatable |
| `-dL` | `--list <FILE>` | File containing list of domains |
| `-s` | `--sources <SOURCES>` | Use only specific sources (`-s crtsh,hackertarget`) |
| `-es` | `--exclude-sources` | Exclude specific sources |
| `-all` | `--all` | Use all 50 sources (slower) |
| `-nW` | `--active` | Display active (DNS-resolved) subdomains only |
| `-oI` | `--ip` | Include resolved host IP (requires `-nW` / `--active`) |
| `-oJ` | `--json` | Write output in JSONL format |
| `-cs` | `--collect-sources` | Include all discovering sources per host (`-oJ` only) |
| `-rz` | `--recursive-zones <N>` | Re-enumerate the top `N` busiest sub-zones recursively |
| `-ls` | `--list-sources` | List all 50 available passive sources |
| `-ck` | `--check-keys` | Validate configured provider API keys |
| `-stats` | `--stats` | Print per-source duration, results, requests, and errors |
| `-silent` | `--silent` | Output subdomains only |

---

## Provider Configuration

By default, `suboxide` loads provider API keys from `~/.config/suboxide/provider-config.yaml` (or via `--provider-config <FILE>`):

```yaml
github:
  - ${GITHUB_TOKEN}
shodan:
  - ${SHODAN_API_KEY}
virustotal:
  - ${VT_API_KEY}
securitytrails:
  - ${SECURITYTRAILS_KEY}
```

You can also pass keys directly via environment variables using `<SOURCE>_API_KEY` (e.g., `SHODAN_API_KEY=...`).

---

## Source Coverage (50/50)

All 50 built-in sources from `subfinder v2.17.0` are implemented:

<details>
<summary><strong>View all 50 passive sources</strong> (9 free, 4 optional key, 37 API key)</summary>

- **Free (no key required):** `anubis`, `commoncrawl`, `crtsh`, `hudsonrock`, `rapiddns`, `scanmalware`, `sitedossier`, `thc`, `waybackarchive`
- **Optional key (`~`):** `certspotter`, `crtname`, `hackertarget`, `subdomaincenter`
- **API key (`*`):** `alienvault`, `bevigil`, `bufferover`, `builtwith`, `c99`, `censys`, `chaos`, `chinaz`, `digitalyama`, `dnsdb`, `dnsdumpster`, `dnsrepo`, `domainsproject`, `driftnet`, `fofa`, `fullhunt`, `github`, `intelx`, `leakix`, `merklemap`, `netlas`, `onyphe`, `profundis`, `pugrecon`, `quake`, `reconeer`, `redhuntlabs`, `robtex`, `securitytrails`, `shodan`, `threatbook`, `urlscan`, `validin`, `virustotal`, `whoisxmlapi`, `windvane`, `zoomeyeapi`

</details>

**Lightweight Rust implementation notes:**
- `crtsh`: uses the HTTPS JSON endpoint (`https://crt.sh/?q=%25.<domain>&output=json`); direct PostgreSQL `certwatch` fallback is omitted.
- `securitytrails` & `urlscan`: apex/public-suffix checks use built-in multi-label suffix tables instead of an external PSL crate.
- `chaos` & `waybackarchive`: read response bodies via `Session` (bounded by `-rsr` / `--response-size-read`) rather than unbuffered line streaming.
- `github`: uses `session.client` and `session.limiter` directly for code search so `X-Ratelimit-Remaining` and `Retry-After` headers on HTTP `403` responses are respected.

---

## Architecture

- [`src/main.rs`](src/main.rs) — CLI entrypoint
- [`src/logger.rs`](src/logger.rs) — Leveled stderr logger (`[INF]`, `[WRN]`, `[ERR]`, `[VER]`, `[DBG]`, `[FTL]`) with `--no-color` and `--silent`
- [`src/subscraping/`](src/subscraping/mod.rs) — `Source` trait, `Emitter`, `Session` (`reqwest` + `rustls`, proxy, response size limit, random User-Agent), `KeyRing`, `RateLimiter`, `RegexSubdomainExtractor`, and archive URL percent-decoder
- [`src/sources/`](src/sources/mod.rs) — All **50** passive subdomain sources
- [`src/passive.rs`](src/passive.rs) — Concurrent passive source orchestrator (`Agent`) with `--max-time`, `--all`, `-s`, `-es`, `--recursive`, and `<SOURCE>_API_KEY` env override
- [`src/resolve.rs`](src/resolve.rs) — Async DNS resolver (`hickory-resolver`, A + AAAA) with wildcard detection and concurrency-limited worker pool
- [`src/runner/`](src/runner/mod.rs) — CLI flag parsing, YAML config loading, glob/regex matching & filtering, recursive sub-zone discovery (`-rz`), `-ck`, `-stats`, and plain/JSONL outputters

---

## Collaboration

Built in collaboration between **[@ShadowRoot32](https://github.com/ShadowRoot32)** and **Antigravity** (Google DeepMind).

---

## Disclaimer

This tool is intended for authorized security research, bug bounty programs, and defensive asset discovery only. Always ensure you have explicit permission before enumerating targets you do not own.
