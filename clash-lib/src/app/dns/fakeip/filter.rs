//! Compact matcher for `fake-ip-filter` patterns.
//!
//! The classic implementation materialises every pattern into a
//! [`crate::common::trie::StringTrie`], which allocates one `HashMap` per
//! domain label plus one `Arc<bool>` per pattern.  A real router config
//! carries ~9100 patterns (9010 of them plain `+.suffix`), which becomes
//! ~14k `HashMap` nodes and ~18k `Arc` allocations on every config load —
//! megabytes of small scattered allocations on a 169 MB device.
//!
//! This module keeps **every** pattern but buckets it by shape:
//!
//! | bucket   | pattern     | matches                                    |
//! |----------|-------------|--------------------------------------------|
//! | `deep`   | `+.foo.com` | `foo.com` itself or any `*.foo.com`         |
//! | `single` | `*.foo.com` | exactly one extra leading label             |
//! | `exact`  | `foo.com`   | exactly `foo.com`                           |
//! | `exotic` | everything else (`+`, `*`, `.foo.com`, `a.*.b.com`, …) | the classic trie |
//!
//! The three hot buckets are hash sets, so a lookup is two or three borrowed
//! `&str` probes and the footprint is the pattern bytes plus set overhead
//! instead of a per-label node graph.  Nothing is dropped, so no pattern can
//! silently stop matching — and because the constant factor is tiny, there is
//! no need to prune "unused" entries to keep the router healthy.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::common::trie;

/// Unix day number (epoch seconds / 86400).
///
/// Used as the "last hit day" stamp so the on-router upkeep script can compare
/// digits instead of timestamps.  `0` means "never hit since this process
/// started", which is why the script must take `max(persisted, kernel)`.
pub fn day_number() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as u32)
        .unwrap_or(0)
}

/// Where a pattern ended up after bucketing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Bucket {
    Deep,
    Single,
    Exact,
    Exotic,
}

/// Borrowed summary for the memory API.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub deep: usize,
    pub single: usize,
    pub exact: usize,
    pub exotic: usize,
    pub total: usize,
    /// Number of skip decisions that matched a pattern.
    pub matched: u64,
}

/// One pattern's last-hit day, already rendered back into config syntax.
#[derive(Debug, Clone)]
pub struct PatternHit {
    /// The pattern as it appeared in `fake-ip-filter`, lowercased and
    /// normalised (`+.foo.com`, `*.foo.com`, `foo.com`, …).
    pub pattern: String,
    /// Unix day number of the last hit.  Never `0`; unhit patterns are absent.
    pub day: u32,
}

/// One successful match: which bucket won, and the pattern key when the bucket
/// can name it.  `key: None` means "matched, but nothing worth tracking".
struct Hit<'a> {
    bucket: Bucket,
    key: Option<&'a str>,
}

/// A parsed `fake-ip-filter`.
pub struct FilterSet {
    deep: HashSet<Box<str>>,
    single: HashSet<Box<str>>,
    exact: HashSet<Box<str>>,
    /// Only materialised when a pattern the buckets cannot express exists.
    exotic: Option<trie::StringTrie<bool>>,
    exotic_count: usize,
    matched: AtomicU64,
    /// Exotic patterns cannot name the specific pattern that matched, so
    /// instead of logging hosts (unbounded) we count how many skip decisions
    /// landed in the exotic bucket.  Surfaced via `/dns/fakeip/hits`.
    exotic_matched: AtomicU64,
    /// `bucket -> (pattern key -> last hit day)`.  Only patterns that have
    /// actually matched since startup appear here, so the footprint is bounded
    /// by *used* entries (hundreds), not by the whole 6115-pattern corpus.
    ///
    /// The bucket is part of the map key because the same bare suffix can
    /// coexist as `foo.com`, `+.foo.com` and `*.foo.com`; keying by suffix
    /// alone would collapse them into whichever spelling hit first.
    ///
    /// A `std::sync::Mutex` is safe here: `matches()` is only ever called from
    /// `FakeDns::should_skip`, which runs while the caller already holds the
    /// `FakeDns` write lock, so this never contends and never awaits.
    hits: std::sync::Mutex<HitMap>,
}

/// Hard ceiling on tracked patterns.  Reached only if more than this many
/// distinct patterns are hit in one process lifetime, which would mean the
/// whole corpus is live — at that point the upkeep script has nothing to
/// delete anyway, so dropping further tracking is harmless.
const HITS_CAP: usize = 8192;

/// Hit tracker keyed by bucket first, then bare suffix.  `total` is kept under
/// the same lock so the cap check is O(1).
#[derive(Default)]
struct HitMap {
    total: usize,
    by_bucket: HashMap<Bucket, HashMap<Box<str>, u32>>,
}

impl FilterSet {
    /// Build from config patterns.  Returns `None` when no pattern is usable,
    /// matching the old "empty filter means no filter" behaviour.
    pub fn from_patterns<'a, I>(patterns: I) -> Option<Self>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut set = FilterSet {
            deep: HashSet::new(),
            single: HashSet::new(),
            exact: HashSet::new(),
            exotic: None,
            exotic_count: 0,
            matched: AtomicU64::new(0),
            exotic_matched: AtomicU64::new(0),
            hits: std::sync::Mutex::new(HitMap::default()),
        };

        let mut exotic_patterns: Vec<Box<str>> = Vec::new();
        let mut dropped = 0usize;

        for raw in patterns {
            let Some((key, bucket)) = classify(raw) else {
                dropped += 1;
                continue;
            };

            match bucket {
                Bucket::Deep => {
                    set.deep.insert(key);
                }
                Bucket::Single => {
                    set.single.insert(key);
                }
                Bucket::Exact => {
                    set.exact.insert(key);
                }
                Bucket::Exotic => exotic_patterns.push(key),
            }
        }

        if dropped > 0 {
            // The trie rejected these too; keep the old behaviour, but say so
            // instead of silently discarding config.
            tracing::debug!(
                "fake-ip-filter: ignored {} unparsable pattern(s)",
                dropped
            );
        }

        if !exotic_patterns.is_empty() {
            let mut tree = trie::StringTrie::new();
            for pattern in &exotic_patterns {
                tree.insert(pattern, Arc::new(true));
            }
            set.exotic_count = exotic_patterns.len();
            set.exotic = Some(tree);
        }

        if set.is_empty() {
            return None;
        }

        tracing::debug!(
            deep = set.deep.len(),
            single = set.single.len(),
            exact = set.exact.len(),
            exotic = set.exotic_count,
            "fake-ip-filter indexed"
        );

        Some(set)
    }

    pub fn len(&self) -> usize {
        self.deep.len() + self.single.len() + self.exact.len() + self.exotic_count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `host` is covered by the filter (i.e. must resolve to a real IP
    /// instead of a fake one).
    pub fn matches(&self, host: &str) -> bool {
        // Mirror the trie's own domain validation: no trailing dot, no empty
        // leading label, at least one non-empty label.
        if host.is_empty() || host.ends_with('.') || host.starts_with('.') {
            return false;
        }

        // DNS names are case-insensitive; the trie compared bytes, so patterns
        // are lowercased at build time and hosts are lowercased here.  Only
        // allocate when the host actually has uppercase bytes.
        let lowered;
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = host.to_ascii_lowercase();
            lowered.as_str()
        } else {
            host
        };

        if let Some(hit) = self.matches_lowered(host) {
            self.matched.fetch_add(1, Ordering::Relaxed);
            if hit.bucket == Bucket::Exotic {
                self.exotic_matched.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(key) = hit.key {
                self.record_hit(hit.bucket, key);
            }
            return true;
        }
        false
    }

    /// Stamp `pattern` with today's day number.  Called at most once per
    /// filtered lookup, so the mutex is taken once per *hit*, never per miss.
    ///
    /// Once [`HITS_CAP`] distinct patterns are tracked, new ones are ignored
    /// rather than evicting old ones: an untracked-but-hit pattern would look
    /// cold to the upkeep script, and "looks cold" is what eventually deletes
    /// it.  Refusing to grow is the safe failure mode; the cap is far above any
    /// realistic live subset (a hit means the domain was just resolved, so the
    /// tracked set is the in-use set).
    fn record_hit(&self, bucket: Bucket, key: &str) {
        let Ok(mut hits) = self.hits.lock() else {
            return;
        };
        let today = day_number();
        if let Some(day) = hits
            .by_bucket
            .get_mut(&bucket)
            .and_then(|m| m.get_mut(key))
        {
            *day = today;
        } else if hits.total < HITS_CAP {
            hits.by_bucket
                .entry(bucket)
                .or_default()
                .insert(Box::from(key), today);
            hits.total += 1;
        }
    }

    /// Every pattern that has matched since this process started, rendered back
    /// into config syntax so the upkeep script can match it against the lists.
    pub fn hits(&self) -> Vec<PatternHit> {
        let Ok(hits) = self.hits.lock() else {
            return Vec::new();
        };
        hits.by_bucket
            .iter()
            .flat_map(|(bucket, map)| {
                map.iter().map(move |(key, day)| PatternHit {
                    pattern: render_key(*bucket, key),
                    day: *day,
                })
            })
            .collect()
    }

    fn matches_lowered(&self, host: &str) -> Option<Hit<'_>> {
        if !self.exact.is_empty()
            && let Some(key) = self.exact.get(host)
        {
            return Some(Hit {
                bucket: Bucket::Exact,
                key: Some(&**key),
            });
        }

        // `+.foo.com` covers foo.com and every descendant: walk the label
        // suffixes of the host, which is O(labels) probes.
        if !self.deep.is_empty() {
            let mut suffix = host;
            loop {
                if let Some(key) = self.deep.get(suffix) {
                    return Some(Hit {
                        bucket: Bucket::Deep,
                        key: Some(&**key),
                    });
                }
                match suffix.split_once('.') {
                    Some((_, tail)) => suffix = tail,
                    None => break,
                }
            }
        }

        // `*.foo.com` is exactly one extra label, so only the host minus its
        // first label can match.
        if !self.single.is_empty()
            && let Some((_, tail)) = host.split_once('.')
            && let Some(key) = self.single.get(tail)
        {
            return Some(Hit {
                bucket: Bucket::Single,
                key: Some(&**key),
            });
        }

        if let Some(tree) = &self.exotic
            && tree.search(host).is_some()
        {
            // `key: None` on purpose.  The trie cannot hand back which pattern
            // matched, and an exotic pattern like `+.stun.*.*` matches unbounded
            // distinct hosts — recording each one would turn the tracker into an
            // unbounded host log.  Instead `matches` bumps `exotic_matched` so
            // `/dns/fakeip/hits` can still report that exotic patterns are live.
            return Some(Hit {
                bucket: Bucket::Exotic,
                key: None,
            });
        }

        None
    }

    /// How many skip decisions matched an exotic (glob/trie) pattern.
    pub fn exotic_matches(&self) -> u64 {
        self.exotic_matched.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> Stats {
        Stats {
            deep: self.deep.len(),
            single: self.single.len(),
            exact: self.exact.len(),
            exotic: self.exotic_count,
            total: self.len(),
            matched: self.matched.load(Ordering::Relaxed),
        }
    }
}

/// The buckets store a bare suffix; restore the `+.` / `*.` prefix so the
/// output lines up with how the pattern appears in `config.yaml`.
fn render_key(bucket: Bucket, key: &str) -> String {
    match bucket {
        Bucket::Deep => format!("+.{key}"),
        Bucket::Single => format!("*.{key}"),
        // Exotic patterns are never tracked, so a stored exotic key can only be
        // a suffix the trie handed back verbatim.
        Bucket::Exact | Bucket::Exotic => key.to_string(),
    }
}

/// Bucket one raw pattern, returning its lowercased key.
///
/// Returns `None` only for patterns the trie would also reject, so bucketing
/// never changes which entries are effective.
fn classify(raw: &str) -> Option<(Box<str>, Bucket)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // `valid_and_split_domain` is the trie's own gatekeeper: it rejects a
    // trailing dot and empty interior labels.
    let (_, valid) = trie::valid_and_split_domain(trimmed);
    if !valid {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();

    if let Some(rest) = lower.strip_prefix("+.") {
        // A clean `+.suffix` is the 99% case and needs no trie.
        if is_plain_suffix(rest) {
            return Some((Box::from(rest), Bucket::Deep));
        }
        return Some((Box::from(lower), Bucket::Exotic));
    }

    if let Some(rest) = lower.strip_prefix("*.") {
        if is_plain_suffix(rest) {
            return Some((Box::from(rest), Bucket::Single));
        }
        return Some((Box::from(lower), Bucket::Exotic));
    }

    // Bare `+`/`*`, leading-dot suffixes, mid-pattern wildcards: the trie
    // handles those, and so does it here.
    if lower.starts_with('+')
        || lower.starts_with('*')
        || lower.starts_with('.')
        || lower.contains('*')
        || lower.contains('+')
    {
        return Some((Box::from(lower), Bucket::Exotic));
    }

    Some((Box::from(lower), Bucket::Exact))
}

/// A suffix usable as a plain host-suffix key: no wildcards, no empty labels,
/// does not start with a dot.
fn is_plain_suffix(rest: &str) -> bool {
    !rest.is_empty()
        && !rest.starts_with('.')
        && !rest.contains('*')
        && !rest.contains('+')
        && rest.split('.').all(|label| !label.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{Bucket, FilterSet, classify};

    fn set(patterns: &[&str]) -> FilterSet {
        FilterSet::from_patterns(patterns.iter().copied()).expect("non-empty filter")
    }

    #[test]
    fn buckets_are_recognised() {
        assert_eq!(classify("+.foo.com").unwrap().1, Bucket::Deep);
        assert_eq!(classify("*.foo.com").unwrap().1, Bucket::Single);
        assert_eq!(classify("foo.com").unwrap().1, Bucket::Exact);
        assert_eq!(classify("+").unwrap().1, Bucket::Exotic);
        assert_eq!(classify("*").unwrap().1, Bucket::Exotic);
        assert_eq!(classify(".foo.com").unwrap().1, Bucket::Exotic);
        assert_eq!(classify("+.stun.*.*").unwrap().1, Bucket::Exotic);
        assert!(classify("").is_none());
        assert!(classify("foo.com.").is_none());
        assert!(classify("a..b").is_none());
    }

    #[test]
    fn empty_filter_is_none() {
        assert!(FilterSet::from_patterns(std::iter::empty()).is_none());
        assert!(FilterSet::from_patterns(["", "foo.com."]).is_none());
    }

    #[test]
    fn deep_matches_self_and_descendants() {
        let f = set(&["+.example.com"]);
        assert!(f.matches("example.com"));
        assert!(f.matches("a.example.com"));
        assert!(f.matches("a.b.example.com"));
        assert!(!f.matches("notexample.com"));
        assert!(!f.matches("example.com.cn"));
    }

    #[test]
    fn single_matches_exactly_one_label() {
        let f = set(&["*.example.com"]);
        assert!(f.matches("a.example.com"));
        assert!(!f.matches("example.com"));
        assert!(!f.matches("a.b.example.com"));
    }

    #[test]
    fn exact_matches_only_itself() {
        let f = set(&["example.com"]);
        assert!(f.matches("example.com"));
        assert!(!f.matches("www.example.com"));
    }

    #[test]
    fn exotic_keeps_trie_semantics() {
        let f = set(&["+.stun.*.*"]);
        assert!(f.matches("global.stun.website.com"));
        // The trie's `+` branch matches the zero-prefix form too, so the
        // two-wildcard tail collapses onto any `stun.*.*` host.  This is the
        // upstream trie behaviour (unchanged by the bucketing refactor).
        assert!(f.matches("stun.website.com"));
        assert!(!f.matches("stun.website"));
        assert!(!f.matches("example.com"));
        assert_eq!(f.stats().exotic, 1);
    }

    #[test]
    fn bare_plus_matches_everything_like_the_trie() {
        let f = set(&["+"]);
        assert!(f.matches("a.example.com"));
        assert!(f.matches("localhost"));
    }

    #[test]
    fn matches_are_case_insensitive() {
        let f = set(&["+.Example.COM"]);
        assert!(f.matches("a.example.com"));
        assert!(f.matches("A.EXAMPLE.COM"));
    }

    #[test]
    fn invalid_hosts_are_never_filtered() {
        let f = set(&["+"]);
        assert!(!f.matches(""));
        assert!(!f.matches("host."));
        assert!(!f.matches(".host"));
    }

    #[test]
    fn real_config_shape_lands_in_fast_buckets() {
        // Mirrors the router corpus: 9010 `+.suffix`, 45 exact, 23 `*.suffix`,
        // 22 exotic.
        let mut patterns = Vec::new();
        for i in 0..9010 {
            patterns.push(format!("+.d{i}.example"));
        }
        for i in 0..45 {
            patterns.push(format!("e{i}.example"));
        }
        for i in 0..23 {
            patterns.push(format!("*.s{i}.example"));
        }
        for i in 0..22 {
            patterns.push(format!("+.m.*.x{i}"));
        }
        let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let f = FilterSet::from_patterns(refs).unwrap();
        let s = f.stats();
        assert_eq!(s.deep, 9010);
        assert_eq!(s.exact, 45);
        assert_eq!(s.single, 23);
        assert_eq!(s.exotic, 22);
        assert_eq!(s.total, 9100);
        assert!(f.matches("cdn.d1234.example"));
        assert!(f.matches("e44.example"));
        assert!(f.matches("one.s22.example"));
    }

    #[test]
    fn matched_counter_advances() {
        let f = set(&["+.example.com"]);
        assert_eq!(f.stats().matched, 0);
        assert!(f.matches("a.example.com"));
        assert!(!f.matches("other.test"));
        assert_eq!(f.stats().matched, 1);
    }

    #[test]
    fn hits_are_recorded_with_the_pattern_spelling() {
        let f = set(&["+.example.com", "*.single.test", "exact.test"]);
        assert!(f.matches("a.example.com"));
        assert!(f.matches("b.example.com"));
        assert!(f.matches("one.single.test"));
        assert!(f.matches("exact.test"));
        assert!(!f.matches("miss.test"));

        let hits = f.hits();
        let mut got: Vec<(String, u32)> =
            hits.into_iter().map(|h| (h.pattern, h.day)).collect();
        got.sort();
        let today = super::day_number();
        assert_eq!(
            got,
            vec![
                ("*.single.test".to_string(), today),
                ("+.example.com".to_string(), today),
                ("exact.test".to_string(), today),
            ]
        );
    }

    #[test]
    fn same_suffix_in_different_buckets_is_tracked_separately() {
        // `+.foo.com` (Deep) shadows Exact and Single for every host it
        // covers, so hit tracking only observes Deep here.  The storage can
        // still hold all three spellings independently.
        let f = set(&["foo.com", "+.foo.com", "*.foo.com"]);
        assert!(f.matches("foo.com"));
        assert!(f.matches("a.foo.com"));
        let mut patterns: Vec<String> =
            f.hits().into_iter().map(|h| h.pattern).collect();
        patterns.sort();
        // Bare name hit Exact; descendant hit Deep (which shadows Single).
        assert_eq!(
            patterns,
            vec!["+.foo.com".to_string(), "foo.com".to_string()]
        );

        // Directly record the same bare suffix under every bucket and make
        // sure none of them collide in the map.
        let f = set(&["foo.com", "+.foo.com", "*.foo.com"]);
        for bucket in [Bucket::Exact, Bucket::Deep, Bucket::Single] {
            f.record_hit(bucket, "foo.com");
        }
        let mut patterns: Vec<String> =
            f.hits().into_iter().map(|h| h.pattern).collect();
        patterns.sort();
        assert_eq!(
            patterns,
            vec![
                "*.foo.com".to_string(),
                "+.foo.com".to_string(),
                "foo.com".to_string(),
            ]
        );
    }

    #[test]
    fn deep_and_single_same_suffix_both_tracked() {
        // Deep (`+.foo.com`) also covers one-label hosts, and takes priority
        // in the matcher, so a host under `*.foo.com` only reaches Single when
        // no Deep suffix covers it.
        let f = set(&["+.foo.com", "*.foo.com"]);
        assert!(f.matches("a.foo.com"));
        assert!(f.matches("a.b.foo.com"));
        let hits = f.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, "+.foo.com");

        // Both buckets can track the same suffix independently.
        let f = set(&["+.foo.com", "*.foo.com"]);
        f.record_hit(Bucket::Deep, "foo.com");
        f.record_hit(Bucket::Single, "foo.com");
        let mut patterns: Vec<String> =
            f.hits().into_iter().map(|h| h.pattern).collect();
        patterns.sort();
        assert_eq!(
            patterns,
            vec!["*.foo.com".to_string(), "+.foo.com".to_string()]
        );
    }

    #[test]
    fn unhit_patterns_are_absent_from_hits() {
        let f = set(&["+.used.com", "+.unused.com"]);
        assert!(f.matches("a.used.com"));
        let hits = f.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, "+.used.com");
    }

    #[test]
    fn a_second_hit_refreshes_the_day() {
        let f = set(&["+.example.com"]);
        assert!(f.matches("a.example.com"));
        {
            // Simulate an older stamp: the tracker must overwrite it, never keep
            // the first day seen.
            let mut guard = f.hits.lock().unwrap();
            *guard
                .by_bucket
                .get_mut(&Bucket::Deep)
                .unwrap()
                .get_mut("example.com")
                .unwrap() = 1;
        }
        assert!(f.matches("b.example.com"));
        let hits = f.hits();
        assert_eq!(hits[0].day, super::day_number());
    }

    #[test]
    fn hit_tracking_stops_growing_at_the_cap() {
        let mut patterns = Vec::new();
        for i in 0..(super::HITS_CAP + 5) {
            patterns.push(format!("+.d{i}.test"));
        }
        let refs: Vec<&str> = patterns.iter().map(String::as_str).collect();
        let f = super::FilterSet::from_patterns(refs).unwrap();
        for i in 0..(super::HITS_CAP + 5) {
            assert!(f.matches(&format!("x.d{i}.test")));
        }
        // Matching still works past the cap; only tracking is refused.
        assert_eq!(f.hits().len(), super::HITS_CAP);
        assert_eq!(f.stats().matched, (super::HITS_CAP + 5) as u64);
    }

    #[test]
    fn exotic_matches_counter_advances_without_tracking_hosts() {
        let f = FilterSet::from_patterns(["+.stun.*.*"]).unwrap();
        assert_eq!(f.exotic_matches(), 0);
        assert!(f.matches("foo.stun.example.com"));
        assert!(f.matches("bar.stun.other.net"));
        assert_eq!(f.exotic_matches(), 2);
        assert_eq!(f.stats().matched, 2);
        assert!(f.hits().is_empty(), "exotic hosts must not be logged");
    }
}
