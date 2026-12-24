//! Prometheus-format metrics registry (openspec change
//! `add-observability`): counters and gauges with labels, rendered
//! as Prometheus text.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// One metric series (name + sorted label pairs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Series {
    pub name: String,
    pub labels: Vec<(String, String)>,
}

/// A simple registry: atomic cells keyed by series.
pub struct Metrics {
    cells: Mutex<BTreeMap<Series, std::sync::Arc<AtomicU64>>>,
}

impl Metrics {
    pub fn new() -> Self {
        Metrics {
            cells: Mutex::new(BTreeMap::new()),
        }
    }

    fn cell(&self, name: &str, labels: &[(&str, &str)]) -> Option<std::sync::Arc<AtomicU64>> {
        let mut sorted: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        sorted.sort();
        let series = Series {
            name: sanitize_name(name),
            labels: sorted,
        };
        let mut cells = match self.cells.lock() {
            Ok(cells) => cells,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Arc so callers can hot-path increment without the map
        // lock (get_or_insert clones the Arc, not the counter).
        use std::collections::btree_map::Entry;
        Some(match cells.entry(series) {
            Entry::Occupied(slot) => std::sync::Arc::clone(slot.get()),
            Entry::Vacant(slot) => {
                let arc = std::sync::Arc::new(AtomicU64::new(0));
                slot.insert(std::sync::Arc::clone(&arc));
                arc
            }
        })
    }

    /// Increment a counter.
    pub fn incr(&self, name: &str, labels: &[(&str, &str)]) {
        if let Some(cell) = self.cell(name, labels) {
            cell.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Set a gauge.
    pub fn set(&self, name: &str, labels: &[(&str, &str)], value: u64) {
        if let Some(cell) = self.cell(name, labels) {
            cell.store(value, Ordering::Relaxed);
        }
    }

    /// Add to a counter/gauge.
    pub fn add(&self, name: &str, labels: &[(&str, &str)], value: u64) {
        if let Some(cell) = self.cell(name, labels) {
            cell.fetch_add(value, Ordering::Relaxed);
        }
    }

    /// Snapshot every series under one metric name: (labels, value).
    pub fn series(&self, name: &str) -> Vec<(Vec<(String, String)>, u64)> {
        let want = sanitize_name(name);
        let snapshot = |cells: &BTreeMap<Series, std::sync::Arc<AtomicU64>>| {
            cells
                .iter()
                .filter(|(series, _)| series.name == want)
                .map(|(series, cell)| (series.labels.clone(), cell.load(Ordering::Relaxed)))
                .collect()
        };
        match self.cells.lock() {
            Ok(cells) => snapshot(&cells),
            Err(poisoned) => snapshot(&poisoned.into_inner()),
        }
    }

    /// Render the whole registry in Prometheus text format.
    pub fn render(&self) -> String {
        let cells = match self.cells.lock() {
            Ok(cells) => cells,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut out = String::new();
        let mut last_name = String::new();
        for (series, cell) in cells.iter() {
            if series.name != last_name {
                if !last_name.is_empty() {
                    out.push('\n');
                }
                out.push_str(&format!("# TYPE {} gauge\n", series.name));
                last_name = series.name.clone();
            }
            let labels = if series.labels.is_empty() {
                String::new()
            } else {
                let pairs: Vec<String> = series
                    .labels
                    .iter()
                    .map(|(k, v)| format!("{}=\"{}\"", sanitize_label(k), escape_label(v)))
                    .collect();
                format!("{{{}}}", pairs.join(","))
            };
            out.push_str(&format!(
                "{}{} {}\n",
                series.name,
                labels,
                cell.load(Ordering::Relaxed)
            ));
        }
        out
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

fn sanitize_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn sanitize_label(name: &str) -> String {
    sanitize_name(name)
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_prometheus_text() {
        let metrics = Metrics::new();
        metrics.incr("op_cookie_failures_total", &[("reason", "BadMac")]);
        metrics.incr("op_cookie_failures_total", &[("reason", "BadMac")]);
        metrics.set("link_state", &[("bot", "alpha"), ("state", "up")], 1);
        let text = metrics.render();
        assert!(
            text.contains("# TYPE op_cookie_failures_total gauge"),
            "{text}"
        );
        assert!(
            text.contains("op_cookie_failures_total{reason=\"BadMac\"} 2"),
            "{text}"
        );
        assert!(
            text.contains("link_state{bot=\"alpha\",state=\"up\"} 1"),
            "{text}"
        );
    }

    #[test]
    fn label_values_escaped() {
        let metrics = Metrics::new();
        metrics.set("x", &[("path", "a\"b\\c")], 1);
        let text = metrics.render();
        assert!(text.contains("path=\"a\\\"b\\\\c\""), "{text}");
    }

    #[test]
    fn names_sanitized() {
        let metrics = Metrics::new();
        metrics.incr("bad name!", &[]);
        assert!(metrics.render().contains("bad_name_ 1"), "sanitized");
    }

    #[test]
    fn series_snapshot_filters_by_name() {
        let metrics = Metrics::new();
        metrics.set("link_state", &[("bot", "a"), ("state", "up")], 1);
        metrics.set("link_state", &[("bot", "b"), ("state", "down")], 0);
        metrics.incr("deploys_total", &[]);
        let rows = metrics.series("link_state");
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.contains(&(
            vec![("bot".into(), "a".into()), ("state".into(), "up".into())],
            1
        )));
        assert!(metrics.series("absent").is_empty());
    }
}
