//! Minimal leveled logger mirroring projectdiscovery/gologger output
//! (`[INF]`, `[WRN]`, `[ERR]`, `[DBG]`, `[VER]`, `[FTL]`), written to stderr.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Silent = 0,
    Fatal = 1,
    Error = 2,
    Info = 3,
    Warning = 4,
    Verbose = 5,
    Debug = 6,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static NO_COLOR: AtomicBool = AtomicBool::new(false);

pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn level() -> Level {
    match LEVEL.load(Ordering::Relaxed) {
        0 => Level::Silent,
        1 => Level::Fatal,
        2 => Level::Error,
        3 => Level::Info,
        4 => Level::Warning,
        5 => Level::Verbose,
        _ => Level::Debug,
    }
}

pub fn set_no_color(v: bool) {
    NO_COLOR.store(v, Ordering::Relaxed);
}

pub fn no_color() -> bool {
    NO_COLOR.load(Ordering::Relaxed)
}

fn enabled(l: Level) -> bool {
    // Fatal and errors are always printed unless fully silent; warnings and
    // info share the default level like gologger.
    let cur = level();
    match l {
        Level::Fatal => true,
        Level::Silent => false,
        Level::Warning => cur >= Level::Info,
        other => cur >= other,
    }
}

fn emit(l: Level, tag: &str, color: &str, msg: &str) {
    if !enabled(l) {
        return;
    }
    if no_color() {
        eprintln!("[{tag}] {msg}");
    } else {
        eprintln!("[\x1b[{color}m{tag}\x1b[0m] {msg}");
    }
}

pub fn info(msg: &str) {
    emit(Level::Info, "INF", "34", msg);
}

pub fn warning(msg: &str) {
    emit(Level::Warning, "WRN", "33", msg);
}

pub fn error(msg: &str) {
    emit(Level::Error, "ERR", "31", msg);
}

pub fn verbose(msg: &str) {
    emit(Level::Verbose, "VER", "36", msg);
}

pub fn debug(msg: &str) {
    emit(Level::Debug, "DBG", "35", msg);
}

/// Prints a fatal message and exits with status 1.
pub fn fatal(msg: &str) -> ! {
    emit(Level::Fatal, "FTL", "1;31", msg);
    std::process::exit(1);
}

/// Prints a line without a level tag (banner, stats), unless silent.
pub fn plain(msg: &str) {
    if level() != Level::Silent {
        eprintln!("{msg}");
    }
}
