//! Source statistics printing and aggregation, ported from `pkg/runner/stats.go`.

use std::collections::HashMap;
use std::time::Duration;

use crate::logger;
use crate::subscraping::Statistics;

pub fn print_statistics(stats: &HashMap<String, Statistics>) {
    let mut names: Vec<&String> = stats.keys().collect();
    names.sort();

    let mut lines = Vec::new();
    let mut skipped = Vec::new();
    for name in names {
        let st = &stats[name];
        if st.skipped {
            skipped.push(format!(" {name}"));
        } else {
            let ms = st.time_taken.as_millis();
            let dur = format_millis(ms);
            lines.push(format!(
                " {:<20} {:<10} {:>10} {:>10} {:>10}",
                name, dur, st.results, st.requests, st.errors
            ));
        }
    }

    if !lines.is_empty() {
        logger::plain(&format!(
            "\n Source               Duration      Results   Requests     Errors\n{}",
            "─".repeat(68)
        ));
        logger::plain(&lines.join("\n"));
        logger::plain("");
    }
    if !skipped.is_empty() {
        logger::plain("\n The following sources were included but skipped...\n");
        logger::plain(&skipped.join("\n"));
        logger::plain("\n");
    }
}

pub fn add_statistics(
    total: &mut HashMap<String, Statistics>,
    run: HashMap<String, Statistics>,
) {
    for (source, stat) in run {
        let seen = total.contains_key(&source);
        let sum = total.entry(source).or_default();
        sum.time_taken += stat.time_taken;
        sum.requests += stat.requests;
        sum.errors += stat.errors;
        sum.results += stat.results;
        sum.skipped = stat.skipped && (!seen || sum.skipped);
    }
}

fn format_millis(ms: u128) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        let secs = ms as f64 / 1000.0;
        format!("{secs:.3}s")
    }
}

pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs == 0 {
        return format!("{}ms", d.as_millis());
    }
    let mins = secs / 60;
    let rem_s = secs % 60;
    if mins > 0 {
        format!("{mins}m {rem_s}s")
    } else {
        let ms = d.subsec_millis();
        format!("{secs}.{ms:03}s")
    }
}
