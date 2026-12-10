//! CLI flags, config merging, `-list-sources` and banner, ported from
//! `pkg/runner/options.go`, `pkg/runner/banners.go` and `pkg/runner/validate.go`.

use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::Parser;

use crate::logger::{self, Level};
use crate::sources;
use crate::subscraping::ratelimit::{parse_rate_map, DEFAULT_RATE_LIMITS};

use super::config::{
    create_provider_config_yaml, default_config_dir, default_config_location,
    default_provider_config_location, load_flag_config,
};
use super::util::{expand_slice_or_file, preprocess_domain};

pub const VERSION: &str = "v2.17.0";

const BANNER: &str = r#"
               __               _     __   
   _______  __/ /_  ____  _  __(_)___/ /__ 
  / ___/ / / / __ \/ __ \| |/_/ / __  / _ \
 (__  ) /_/ / /_/ / /_/ />  </ / /_/ /  __/
/____/\__,_/_.___/\____/_/|_/_/\__,_/\___/ 
"#;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "suboxide",
    about = "Suboxide is a fast passive subdomain discovery tool written in Rust.",
    disable_version_flag = true
)]
pub struct CliArgs {
    /// Domains to find subdomains for (comma-separated or repeatable)
    #[arg(short = 'd', long = "domain", value_name = "DOMAIN")]
    pub domain: Vec<String>,

    /// File containing list of domains for subdomain discovery
    #[arg(long = "list", value_name = "FILE", default_value = "")]
    pub domains_file: String,

    /// Specific sources to use for discovery (-s crtsh,github)
    #[arg(short = 's', long = "sources", value_name = "SOURCES")]
    pub sources: Vec<String>,

    /// Use only sources that can handle subdomains recursively
    #[arg(long = "recursive")]
    pub only_recursive: bool,

    /// Enumerate the n busiest discovered sub-zones again with recursive sources (0 = disabled)
    #[arg(long = "recursive-zones", value_name = "N", default_value_t = 0)]
    pub recursive_zones: usize,

    /// Use all sources for enumeration (slow)
    #[arg(long = "all")]
    pub all: bool,

    /// Sources to exclude from enumeration (-es alienvault,zoomeyeapi)
    #[arg(long = "exclude-sources", value_name = "SOURCES")]
    pub exclude_sources: Vec<String>,

    /// Subdomain or list of subdomains to match (file or comma separated)
    #[arg(short = 'm', long = "match", value_name = "MATCH")]
    pub r#match: Vec<String>,

    /// Subdomain or list of subdomains to filter (file or comma separated)
    #[arg(short = 'f', long = "filter", value_name = "FILTER")]
    pub filter: Vec<String>,

    /// Regex or list of regex to match on output subdomain (cli, file)
    #[arg(long = "match-regex", value_name = "REGEX")]
    pub match_regex: Vec<String>,

    /// Regex or list of regex to filter on output subdomain (cli, file)
    #[arg(long = "filter-regex", value_name = "REGEX")]
    pub filter_regex: Vec<String>,

    /// Maximum number of HTTP requests to send per second (global)
    #[arg(long = "rate-limit", value_name = "N", default_value_t = 0)]
    pub rate_limit: u64,

    /// Maximum number of HTTP requests per second for providers in key=value format
    #[arg(long = "rate-limits", value_name = "MAP")]
    pub rate_limits: Vec<String>,

    /// Maximum concurrent domains and active DNS lookups
    #[arg(short = 't', long = "threads", value_name = "N", default_value_t = 10)]
    pub threads: usize,

    /// Update suboxide to latest version (no-op in Rust build)
    #[arg(long = "update")]
    pub update: bool,

    /// Disable automatic update check
    #[arg(long = "disable-update-check")]
    pub disable_update_check: bool,

    /// File to write output to
    #[arg(short = 'o', long = "output", value_name = "FILE", default_value = "")]
    pub output_file: String,

    /// Write output in JSONL format
    #[arg(long = "json")]
    pub json: bool,

    /// Directory to write output (-dL only)
    #[arg(long = "output-dir", value_name = "DIR", default_value = "")]
    pub output_directory: String,

    /// Include all sources in the output (-json only)
    #[arg(long = "collect-sources")]
    pub capture_sources: bool,

    /// Include host IP in output (-active only)
    #[arg(long = "ip")]
    pub host_ip: bool,

    /// Flag config file
    #[arg(long = "config", value_name = "FILE")]
    pub config: Option<String>,

    /// Provider config file
    #[arg(long = "provider-config", value_name = "FILE")]
    pub provider_config: Option<String>,

    /// Comma separated list of resolvers to use
    #[arg(short = 'r', long = "resolvers", value_name = "RESOLVERS")]
    pub resolvers: Vec<String>,

    /// File containing list of resolvers to use
    #[arg(long = "rlist", value_name = "FILE", default_value = "")]
    pub resolver_list: String,

    /// Display active subdomains only
    #[arg(long = "active")]
    pub remove_wildcard: bool,

    /// HTTP proxy to use with suboxide
    #[arg(long = "proxy", value_name = "URL", default_value = "")]
    pub proxy: String,

    /// Exclude IPs from the list of domains
    #[arg(long = "exclude-ip")]
    pub exclude_ips: bool,

    /// Limit the number of results per source (0 = unlimited)
    #[arg(long = "max-results", value_name = "N", default_value_t = 0)]
    pub max_results: usize,

    /// Show only subdomains in output
    #[arg(long = "silent")]
    pub silent: bool,

    /// Show version of suboxide
    #[arg(short = 'V', long = "version")]
    pub version: bool,

    /// Show verbose output
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    /// Disable color in output
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// List all available sources (-oJ for JSON)
    #[arg(long = "list-sources")]
    pub list_sources: bool,

    /// Check the configured provider keys and report their status (-oJ for JSON)
    #[arg(long = "check-keys")]
    pub check_keys: bool,

    /// Report source statistics
    #[arg(long = "stats")]
    pub statistics: bool,

    /// Seconds to wait before timing out
    #[arg(long = "timeout", value_name = "SECS", default_value_t = 30)]
    pub timeout: u64,

    /// Minutes to wait for enumeration results
    #[arg(long = "max-time", value_name = "MINS", default_value_t = 10)]
    pub max_enumeration_time: u64,

    /// Max response body size to read in bytes from passive sources (0 = unlimited)
    #[arg(long = "response-size-read", value_name = "BYTES", default_value_t = 0)]
    pub max_response_body_size: usize,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub verbose: bool,
    pub no_color: bool,
    pub json: bool,
    pub host_ip: bool,
    pub silent: bool,
    pub list_sources: bool,
    pub check_keys: bool,
    pub remove_wildcard: bool,
    pub capture_sources: bool,
    pub stdin: bool,
    pub only_recursive: bool,
    pub recursive_zones: usize,
    pub all: bool,
    pub statistics: bool,
    pub threads: usize,
    pub timeout: u64,
    pub max_enumeration_time: u64,
    pub domain: Vec<String>,
    pub domains_file: String,
    pub output_file: String,
    pub output_directory: String,
    pub sources: Vec<String>,
    pub exclude_sources: Vec<String>,
    pub resolvers: Vec<String>,
    pub resolver_list: String,
    #[allow(dead_code)]
    pub config: PathBuf,
    pub provider_config: PathBuf,
    pub proxy: String,
    pub rate_limit: u64,
    pub rate_limits: Vec<String>,
    pub exclude_ips: bool,
    pub r#match: Vec<String>,
    pub filter: Vec<String>,
    pub match_regex: Vec<String>,
    pub filter_regex: Vec<String>,
    pub max_results: usize,
    pub max_response_body_size: usize,
}

/// Rewrites Go-style single-dash flags (`-dL`, `-oJ`, `-silent`, `-all`, etc.)
/// into `--long` flags so `clap` accepts the exact CLI syntax of Go subfinder.
fn normalize_cli_args() -> Vec<String> {
    const MAP: &[(&str, &str)] = &[
        ("-dL", "--list"),
        ("-rz", "--recursive-zones"),
        ("-es", "--exclude-sources"),
        ("-rl", "--rate-limit"),
        ("-rls", "--rate-limits"),
        ("-up", "--update"),
        ("-duc", "--disable-update-check"),
        ("-oJ", "--json"),
        ("-oD", "--output-dir"),
        ("-cs", "--collect-sources"),
        ("-oI", "--ip"),
        ("-pc", "--provider-config"),
        ("-rL", "--rlist"),
        ("-nW", "--active"),
        ("-ei", "--exclude-ip"),
        ("-mr", "--max-results"),
        ("-nc", "--no-color"),
        ("-ls", "--list-sources"),
        ("-ck", "--check-keys"),
        ("-rsr", "--response-size-read"),
        ("-domain", "--domain"),
        ("-list", "--list"),
        ("-sources", "--sources"),
        ("-recursive", "--recursive"),
        ("-recursive-zones", "--recursive-zones"),
        ("-all", "--all"),
        ("-exclude-sources", "--exclude-sources"),
        ("-match", "--match"),
        ("-filter", "--filter"),
        ("-match-regex", "--match-regex"),
        ("-filter-regex", "--filter-regex"),
        ("-rate-limit", "--rate-limit"),
        ("-rate-limits", "--rate-limits"),
        ("-threads", "--threads"),
        ("-update", "--update"),
        ("-disable-update-check", "--disable-update-check"),
        ("-output", "--output"),
        ("-json", "--json"),
        ("-output-dir", "--output-dir"),
        ("-collect-sources", "--collect-sources"),
        ("-ip", "--ip"),
        ("-config", "--config"),
        ("-provider-config", "--provider-config"),
        ("-resolvers", "--resolvers"),
        ("-rlist", "--rlist"),
        ("-active", "--active"),
        ("-proxy", "--proxy"),
        ("-exclude-ip", "--exclude-ip"),
        ("-max-results", "--max-results"),
        ("-silent", "--silent"),
        ("-version", "--version"),
        ("-no-color", "--no-color"),
        ("-list-sources", "--list-sources"),
        ("-check-keys", "--check-keys"),
        ("-stats", "--stats"),
        ("-timeout", "--timeout"),
        ("-max-time", "--max-time"),
        ("-response-size-read", "--response-size-read"),
    ];

    let mut out = Vec::new();
    for (idx, arg) in std::env::args().enumerate() {
        if idx == 0 {
            out.push(arg);
            continue;
        }
        if arg.starts_with("--") || !arg.starts_with('-') || arg == "-" {
            out.push(arg);
            continue;
        }
        let (flag, val) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg.as_str(), None),
        };
        if let Some((_, long)) = MAP.iter().find(|&&(k, _)| k == flag) {
            match val {
                Some(v) => out.push(format!("{long}={v}")),
                None => out.push((*long).to_string()),
            }
        } else {
            out.push(arg);
        }
    }
    out
}

pub fn show_banner() {
    logger::plain(BANNER);
    logger::plain("\t\tpassive subdomain discovery in Rust\n");
}

pub fn parse_options() -> Result<Options> {
    let args = CliArgs::parse_from(normalize_cli_args());

    let default_cfg = default_config_location();
    let default_pc = default_provider_config_location();
    if !default_pc.exists() {
        if let Err(e) = create_provider_config_yaml(&default_pc) {
            logger::error(&format!("Could not create provider config file: {e}"));
        }
    }

    let config_path = args
        .config
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_cfg.clone());
    let mut provider_config_path = args
        .provider_config
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_pc.clone());

    let file_cfg = if config_path.exists() {
        load_flag_config(&config_path)?
    } else {
        Default::default()
    };

    if args.provider_config.is_none() {
        if let Some(pc) = file_cfg.provider_config.filter(|s| !s.is_empty()) {
            provider_config_path = PathBuf::from(pc);
        }
    }

    let mut domains = expand_slice_or_file(&args.domain, true)?;
    for d in &mut domains {
        *d = preprocess_domain(d);
    }
    domains.retain(|d| !d.is_empty());

    let mut sources = expand_slice_or_file(&args.sources, true)?;
    if sources.is_empty() && !file_cfg.sources.is_empty() {
        sources = expand_slice_or_file(&file_cfg.sources, true)?;
    }
    let mut exclude_sources = expand_slice_or_file(&args.exclude_sources, true)?;
    if exclude_sources.is_empty() && !file_cfg.exclude_sources.is_empty() {
        exclude_sources = expand_slice_or_file(&file_cfg.exclude_sources, true)?;
    }

    let mut resolvers = expand_slice_or_file(&args.resolvers, true)?;
    if resolvers.is_empty() {
        let cfg_res = if !file_cfg.resolvers.is_empty() {
            &file_cfg.resolvers
        } else {
            &file_cfg.r
        };
        resolvers = expand_slice_or_file(cfg_res, true)?;
    }

    let mut rate_limits: Vec<String> = DEFAULT_RATE_LIMITS.iter().map(|s| (*s).to_string()).collect();
    rate_limits.extend(file_cfg.rate_limits);
    rate_limits.extend(args.rate_limits);

    let threads = if args.threads != 10 {
        args.threads
    } else {
        file_cfg.threads.or(file_cfg.t).unwrap_or(args.threads)
    };

    let options = Options {
        verbose: args.verbose,
        no_color: args.no_color,
        json: args.json,
        host_ip: args.host_ip,
        silent: args.silent,
        list_sources: args.list_sources,
        check_keys: args.check_keys,
        remove_wildcard: args.remove_wildcard,
        capture_sources: args.capture_sources,
        stdin: !io::stdin().is_terminal(),
        only_recursive: args.only_recursive || file_cfg.recursive.unwrap_or(false),
        recursive_zones: if args.recursive_zones > 0 {
            args.recursive_zones
        } else {
            file_cfg.recursive_zones.unwrap_or(0)
        },
        all: args.all || file_cfg.all.unwrap_or(false),
        statistics: args.statistics,
        threads,
        timeout: if args.timeout != 30 {
            args.timeout
        } else {
            file_cfg.timeout.unwrap_or(args.timeout)
        },
        max_enumeration_time: if args.max_enumeration_time != 10 {
            args.max_enumeration_time
        } else {
            file_cfg.max_time.unwrap_or(args.max_enumeration_time)
        },
        domain: domains,
        domains_file: args.domains_file,
        output_file: args.output_file,
        output_directory: args.output_directory,
        sources,
        exclude_sources,
        resolvers,
        resolver_list: args.resolver_list,
        config: config_path,
        provider_config: provider_config_path,
        proxy: if !args.proxy.is_empty() {
            args.proxy
        } else {
            file_cfg.proxy
        },
        rate_limit: if args.rate_limit > 0 {
            args.rate_limit
        } else {
            file_cfg.rate_limit.unwrap_or(0)
        },
        rate_limits,
        exclude_ips: args.exclude_ips,
        r#match: expand_slice_or_file(&args.r#match, true)?,
        filter: expand_slice_or_file(&args.filter, true)?,
        match_regex: expand_slice_or_file(&args.match_regex, false)?,
        filter_regex: expand_slice_or_file(&args.filter_regex, false)?,
        max_results: args.max_results,
        max_response_body_size: args.max_response_body_size,
    };

    configure_output(&options);

    if args.version {
        logger::info(&format!("Current Version: {VERSION}"));
        logger::info(&format!(
            "Suboxide Config Directory: {}",
            default_config_dir().display()
        ));
        std::process::exit(0);
    }

    if args.update {
        show_banner();
        logger::info("suboxide is built from source; rebuild with `cargo install --path . --root ~/.local` to update.");
        std::process::exit(0);
    }

    show_banner();

    if options.list_sources {
        list_sources(&options)?;
        std::process::exit(0);
    }

    validate_options(&options)?;
    Ok(options)
}

pub fn configure_output(options: &Options) {
    if options.verbose {
        logger::set_level(Level::Verbose);
    }
    if options.no_color {
        logger::set_no_color(true);
    }
    if options.silent {
        logger::set_level(Level::Silent);
    }
}

fn validate_options(options: &Options) -> Result<()> {
    if !options.check_keys
        && options.domain.is_empty()
        && options.domains_file.is_empty()
        && !options.stdin
    {
        bail!("no input list provided");
    }
    if options.verbose && options.silent {
        bail!("both verbose and silent mode specified");
    }
    if options.threads == 0 {
        bail!("threads must be positive");
    }
    if options.timeout == 0 {
        bail!("timeout must be positive");
    }
    if options.max_enumeration_time == 0 {
        bail!("max-time must be positive");
    }
    if options.host_ip && !options.remove_wildcard {
        bail!("hostip flag must be used with RemoveWildcard option");
    }

    let valid_sources: HashSet<String> = sources::all_sources()
        .into_iter()
        .map(|s| s.name().to_lowercase())
        .collect();
    let rls = parse_rate_map(&options.rate_limits)?;
    for src in rls.keys() {
        if !valid_sources.contains(src) {
            bail!("invalid source {src} specified in -rls flag");
        }
    }
    Ok(())
}

fn list_sources(options: &Options) -> Result<()> {
    let all = sources::all_sources();
    if options.json {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        for src in &all {
            let row = serde_json::json!({
                "name": src.name(),
                "default": src.is_default(),
                "recursive": src.has_recursive_support(),
                "keyRequirement": src.key_requirement().label(),
            });
            serde_json::to_writer(&mut out, &row)?;
            out.write_all(b"\n")?;
        }
        return Ok(());
    }

    logger::info(&format!(
        "Current list of available sources. [{}]",
        all.len()
    ));
    logger::info("Sources marked with an * require key(s) or token(s) to work.");
    logger::info("Sources marked with a ~ optionally support key(s) for better results.");
    logger::info(&format!(
        "You can modify {} to configure your keys/tokens.\n",
        options.provider_config.display()
    ));

    for src in &all {
        match src.key_requirement() {
            crate::subscraping::KeyRequirement::RequiredKey => println!("{} *", src.name()),
            crate::subscraping::KeyRequirement::OptionalKey => println!("{} ~", src.name()),
            crate::subscraping::KeyRequirement::NoKey => println!("{}", src.name()),
        }
    }
    Ok(())
}
