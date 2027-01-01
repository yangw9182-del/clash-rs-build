use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, MutexGuard, PoisonError, atomic::Ordering},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use portable_atomic::AtomicU64;
use serde::Serialize;

use crate::{proxy::OutboundType, session::ProxyName};

/// Samples kept across all proxies, so memory stays bounded however many
/// proxies there are.
#[cfg(target_vendor = "apple")]
const SAMPLE_CAPACITY: usize = 2048;
#[cfg(not(target_vendor = "apple"))]
const SAMPLE_CAPACITY: usize = 16384;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQuality {
    pub proxy_id: String,
    pub name: String,
    pub provider: Option<String>,
    #[serde(rename = "type")]
    pub proto: OutboundType,
    pub is_group: bool,
    pub sample_count: u64,
    pub successes: u64,
    pub failures: u64,
    pub success_rate: f64,
    pub connect_samples: u64,
    pub connect_duration_ms_average: Option<f64>,
    pub first_response_samples: u64,
    pub first_response_ms_average: Option<f64>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Bytes of this run's connections, open ones included.
    pub upload_total: u64,
    pub download_total: u64,
    pub active_connections: u64,
}

/// Identifies a proxy in API paths: base64url of `provider\0name`, or of the
/// name alone without a provider.
fn proxy_id(proxy: &ProxyName) -> String {
    URL_SAFE_NO_PAD.encode(match &proxy.provider {
        Some(provider) => format!("{provider}\0{}", proxy.name),
        None => proxy.name.clone(),
    })
}

/// The proxy that [`proxy_id`] made `id` from.
pub(crate) fn parse_proxy_id(id: &str) -> Option<ProxyName> {
    let key = String::from_utf8(URL_SAFE_NO_PAD.decode(id).ok()?).ok()?;
    Some(match key.split_once('\0') {
        Some((provider, name)) => ProxyName::new(name, Some(provider)),
        None => key.into(),
    })
}

/// What is counted for one proxy.
struct Totals {
    proto: OutboundType,
    successes: u64,
    failures: u64,
    connect_samples: u64,
    connect_duration_ms: f64,
    first_response_samples: u64,
    first_response_ms: f64,
    last_success_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
    /// Bytes of closed connections.
    upload_total: u64,
    download_total: u64,
}

impl Totals {
    fn new(proto: OutboundType) -> Self {
        Self {
            proto,
            successes: 0,
            failures: 0,
            connect_samples: 0,
            connect_duration_ms: 0.0,
            first_response_samples: 0,
            first_response_ms: 0.0,
            last_success_at: None,
            last_failure_at: None,
            upload_total: 0,
            download_total: 0,
        }
    }

    fn summary(&self, proxy: &ProxyName, live: &LiveTraffic) -> ProxyQuality {
        let live = live.get(proxy).copied().unwrap_or_default();
        let average =
            |total: f64, count: u64| (count > 0).then_some(total / count as f64);
        let sample_count = self.successes + self.failures;
        ProxyQuality {
            proxy_id: proxy_id(proxy),
            name: proxy.name.clone(),
            provider: proxy.provider.clone(),
            proto: self.proto,
            is_group: self.proto.is_group(),
            sample_count,
            successes: self.successes,
            failures: self.failures,
            success_rate: average(self.successes as f64, sample_count)
                .unwrap_or_default(),
            connect_samples: self.connect_samples,
            connect_duration_ms_average: average(
                self.connect_duration_ms,
                self.connect_samples,
            ),
            first_response_samples: self.first_response_samples,
            first_response_ms_average: average(
                self.first_response_ms,
                self.first_response_samples,
            ),
            last_success_at: self.last_success_at,
            last_failure_at: self.last_failure_at,
            upload_total: self.upload_total + live.upload,
            download_total: self.download_total + live.download,
            active_connections: live.connections,
        }
    }
}

/// Traffic of open connections per proxy, which closed totals lack.
pub type LiveTraffic = HashMap<ProxyName, OpenTraffic>;

#[derive(Default, Clone, Copy, Debug)]
pub struct OpenTraffic {
    pub upload: u64,
    pub download: u64,
    pub connections: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualitySample {
    #[serde(skip)]
    proxy: ProxyName,
    /// The connection.
    pub id: uuid::Uuid,
    pub recorded_at: DateTime<Utc>,
    pub success: bool,
    pub connect_duration_ms: Option<f64>,
    pub first_response_ms: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualityReport {
    /// Changes when the statistics start over, on restart or reload.
    pub run_id: String,
    pub started_at: DateTime<Utc>,
    pub updated_at: Option<DateTime<Utc>>,
    pub sample_capacity: usize,
    pub proxies: Vec<ProxyQuality>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyQualityHistory {
    pub run_id: String,
    pub proxy: ProxyQuality,
    /// Oldest first. Older samples leave the shared ring first.
    pub samples: Vec<ProxyQualitySample>,
}

struct State {
    run_id: String,
    started_at: DateTime<Utc>,
    updated_at: Option<DateTime<Utc>>,
    proxies: HashMap<ProxyName, Totals>,
    samples: VecDeque<ProxyQualitySample>,
    /// Monotonic sequence number of `samples.front()`.
    head_seq: u64,
    /// Maps `(connection_id, proxy)` to the latest sample sequence number for
    /// O(1) `record_first_response` updates without scanning `samples`.
    sample_index: HashMap<(uuid::Uuid, ProxyName), u64>,
}

impl State {
    fn record(
        &mut self,
        (proxy, proto): &(ProxyName, OutboundType),
        connection: uuid::Uuid,
        connect_ms: Option<f64>,
        success: bool,
    ) {
        let now = Utc::now();
        let entry = self
            .proxies
            .entry(proxy.clone())
            .or_insert_with(|| Totals::new(*proto));
        if success {
            entry.successes += 1;
            entry.last_success_at = Some(now);
        } else {
            entry.failures += 1;
            entry.last_failure_at = Some(now);
        }
        if let Some(duration) = connect_ms {
            entry.connect_samples += 1;
            entry.connect_duration_ms += duration;
        }
        if self.samples.len() >= SAMPLE_CAPACITY
            && let Some(evicted) = self.samples.pop_front()
        {
            let evicted_seq = self.head_seq;
            self.head_seq += 1;
            let key = (evicted.id, evicted.proxy);
            if self.sample_index.get(&key) == Some(&evicted_seq) {
                self.sample_index.remove(&key);
            }
        }
        let seq = self.head_seq + self.samples.len() as u64;
        self.sample_index.insert((connection, proxy.clone()), seq);
        self.samples.push_back(ProxyQualitySample {
            proxy: proxy.clone(),
            id: connection,
            recorded_at: now,
            success,
            connect_duration_ms: connect_ms,
            first_response_ms: None,
        });
        self.updated_at = Some(now);
    }
}

/// Connect outcomes per proxy for the current run.
#[derive(Default)]
pub struct ProxyQualityStats {
    /// Bumped with each new run, so writers check it without the lock.
    run: AtomicU64,
    state: Mutex<State>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            run_id: String::new(),
            started_at: Utc::now(),
            updated_at: None,
            proxies: HashMap::new(),
            samples: VecDeque::new(),
            head_seq: 0,
            sample_index: HashMap::new(),
        }
    }
}

impl ProxyQualityStats {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state, if `run` is still the current run.
    fn state_of(&self, run: u64) -> Option<MutexGuard<'_, State>> {
        let state = self.lock();
        (run == self.run()).then_some(state)
    }

    /// The current run, to pass back when recording.
    pub fn run(&self) -> u64 {
        self.run.load(Ordering::Acquire)
    }

    /// Starts over when `run_id` is a new run.
    pub fn start_run(&self, run_id: &str) {
        let mut state = self.lock();
        if state.run_id != run_id {
            *state = State {
                run_id: run_id.to_owned(),
                ..Default::default()
            };
            self.run.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Outcomes from an earlier run are dropped.
    pub fn record(
        &self,
        run: u64,
        proxies: &[(ProxyName, OutboundType)],
        connection: uuid::Uuid,
        connect_ms: Option<f64>,
        success: bool,
    ) {
        let Some(mut state) = self.state_of(run) else {
            return;
        };
        for proxy in proxies {
            state.record(proxy, connection, connect_ms, success);
        }
    }

    pub fn record_first_response(
        &self,
        run: u64,
        proxies: &[(ProxyName, OutboundType)],
        connection: uuid::Uuid,
        duration_ms: f64,
    ) {
        let Some(mut state) = self.state_of(run) else {
            return;
        };
        for (proxy, _) in proxies {
            let Some(entry) = state.proxies.get_mut(proxy) else {
                continue;
            };
            entry.first_response_samples += 1;
            entry.first_response_ms += duration_ms;
            let key = (connection, proxy.clone());
            if let Some(&seq) = state.sample_index.get(&key)
                && let Some(pos) = seq.checked_sub(state.head_seq)
                && let Some(sample) = state.samples.get_mut(pos as usize)
            {
                sample.first_response_ms = Some(duration_ms);
            }
        }
    }

    /// Adds a closed connection's bytes.
    pub fn record_closed(
        &self,
        run: u64,
        proxies: &[(ProxyName, OutboundType)],
        upload: u64,
        download: u64,
    ) {
        let Some(mut state) = self.state_of(run) else {
            return;
        };
        for (proxy, _) in proxies {
            if let Some(entry) = state.proxies.get_mut(proxy) {
                entry.upload_total += upload;
                entry.download_total += download;
            }
        }
    }

    /// `live` gets the run read under the state lock, so a reload cannot
    /// slip in between and mix runs.
    pub fn report(
        &self,
        live: impl FnOnce(u64) -> LiveTraffic,
    ) -> ProxyQualityReport {
        let state = self.lock();
        let live = live(self.run());
        ProxyQualityReport {
            run_id: state.run_id.clone(),
            started_at: state.started_at,
            updated_at: state.updated_at,
            sample_capacity: SAMPLE_CAPACITY,
            proxies: state
                .proxies
                .iter()
                .map(|(proxy, totals)| totals.summary(proxy, &live))
                .collect(),
        }
    }

    pub fn history(
        &self,
        proxy: &ProxyName,
        live: impl FnOnce(u64) -> LiveTraffic,
    ) -> Option<ProxyQualityHistory> {
        let state = self.lock();
        let totals = state.proxies.get(proxy)?;
        Some(ProxyQualityHistory {
            run_id: state.run_id.clone(),
            proxy: totals.summary(proxy, &live(self.run())),
            samples: state
                .samples
                .iter()
                .filter(|s| s.proxy == *proxy)
                .cloned()
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(name: &str, provider: Option<&str>) -> (ProxyName, OutboundType) {
        (ProxyName::new(name, provider), OutboundType::Shadowsocks)
    }

    #[test]
    fn a_proxy_id_names_its_proxy_in_a_url() {
        for proxy in [
            ProxyName::new("香港 01/?>", Some("sub-a")),
            ProxyName::new("香港 01/?>", Some("sub-b")),
            ProxyName::from("香港 01/?>"),
        ] {
            let id = proxy_id(&proxy);
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
            );
            assert_eq!(parse_proxy_id(&id), Some(proxy));
        }
        assert_eq!(parse_proxy_id("not base64!"), None);
        assert_eq!(parse_proxy_id("_w"), None, "not UTF-8");
    }

    #[test]
    fn same_name_in_two_providers_is_two_proxies() {
        let stats = ProxyQualityStats::default();
        stats.start_run("run");
        let run = stats.run();
        let a = proxy("hk", Some("a"));
        let b = proxy("hk", Some("b"));
        let id = uuid::Uuid::new_v4();
        stats.record(run, std::slice::from_ref(&a), id, Some(10.0), true);
        stats.record(run, std::slice::from_ref(&b), id, None, false);
        assert_eq!(stats.report(|_| LiveTraffic::new()).proxies.len(), 2);
        let history = stats.history(&a.0, |_| LiveTraffic::new());
        assert_eq!(
            history.map(|h| (h.proxy.successes, h.samples.len())),
            Some((1, 1))
        );
    }

    #[test]
    fn diagnostics_quality_attributes_response_to_latest_attempt_in_current_run()
    -> anyhow::Result<()> {
        let stats = ProxyQualityStats::default();
        let leaf = proxy("node", Some("provider"));
        let group = (ProxyName::from("group"), OutboundType::Fallback);
        let chain = [group.clone(), leaf];
        let connection = uuid::Uuid::new_v4();

        stats.start_run("old");
        let old_run = stats.run();
        stats.record(old_run, &chain, connection, Some(99.0), true);
        stats.start_run("current");
        let run = stats.run();
        stats.record(run, &chain, connection, None, false);
        stats.record(run, &chain, connection, Some(10.0), true);
        let later = uuid::Uuid::new_v4();
        stats.record(run, &chain, later, Some(30.0), true);
        stats.record_first_response(old_run, &chain, connection, 99.0);
        stats.record_first_response(run, &chain, connection, 40.0);
        stats.record_first_response(run, &chain, later, 60.0);

        stats.start_run("current");
        assert_eq!(stats.run(), run);
        for (proxy, _) in &chain {
            let history = stats
                .history(proxy, |_| LiveTraffic::new())
                .ok_or_else(|| anyhow::anyhow!("missing history for {proxy}"))?;
            assert_eq!(history.run_id, "current");
            let summary = history.proxy;
            assert_eq!(summary.is_group, *proxy == group.0);
            assert_eq!(
                (summary.sample_count, summary.successes, summary.failures),
                (3, 2, 1)
            );
            assert_eq!(summary.success_rate, 2.0 / 3.0);
            assert_eq!(summary.connect_samples, 2);
            assert_eq!(summary.connect_duration_ms_average, Some(20.0));
            assert_eq!(summary.first_response_samples, 2);
            assert_eq!(summary.first_response_ms_average, Some(50.0));
            assert_eq!(
                history
                    .samples
                    .iter()
                    .map(|s| (s.id, s.success, s.first_response_ms))
                    .collect::<Vec<_>>(),
                [
                    (connection, false, None),
                    (connection, true, Some(40.0)),
                    (later, true, Some(60.0)),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn open_traffic_is_built_for_the_run_being_reported() {
        let stats = ProxyQualityStats::default();
        stats.start_run("run");
        let run = stats.run();
        let p = proxy("p", None);
        stats.record(
            run,
            std::slice::from_ref(&p),
            uuid::Uuid::new_v4(),
            None,
            true,
        );
        stats.record_closed(run, std::slice::from_ref(&p), 1, 2);
        let mut asked = None;
        let report = stats.report(|r| {
            asked = Some(r);
            LiveTraffic::from([(
                p.0.clone(),
                OpenTraffic {
                    upload: 10,
                    download: 20,
                    connections: 1,
                },
            )])
        });
        assert_eq!(asked, Some(run));
        assert_eq!(
            report
                .proxies
                .iter()
                .map(|q| (q.upload_total, q.download_total, q.active_connections))
                .collect::<Vec<_>>(),
            [(11, 22, 1)]
        );
    }

    #[test]
    fn samples_stay_within_capacity_and_old_runs_are_dropped() {
        let stats = ProxyQualityStats::default();
        stats.start_run("old");
        let old = stats.run();
        stats.start_run("run");
        let run = stats.run();
        let p = proxy("p", None);
        let record = |run| {
            stats.record(
                run,
                std::slice::from_ref(&p),
                uuid::Uuid::new_v4(),
                None,
                true,
            )
        };
        let mut first_id = uuid::Uuid::nil();
        let mut last_id = uuid::Uuid::nil();
        for i in 0..SAMPLE_CAPACITY + 10 {
            let id = uuid::Uuid::new_v4();
            if i == 0 {
                first_id = id;
            }
            last_id = id;
            stats.record(run, std::slice::from_ref(&p), id, None, true);
        }
        record(old);
        stats.record_first_response(run, std::slice::from_ref(&p), first_id, 12.0);
        stats.record_first_response(run, std::slice::from_ref(&p), last_id, 34.0);
        let hist = stats.history(&p.0, |_| LiveTraffic::new());
        assert_eq!(
            hist.as_ref().map(|h| (h.proxy.successes, h.samples.len())),
            Some((SAMPLE_CAPACITY as u64 + 10, SAMPLE_CAPACITY))
        );
        assert_eq!(
            hist.and_then(|h| h.samples.last().and_then(|s| s.first_response_ms)),
            Some(34.0)
        );
        assert!(stats.lock().sample_index.len() <= SAMPLE_CAPACITY);
        stats.start_run("next");
        assert!(stats.report(|_| LiveTraffic::new()).proxies.is_empty());
    }
}
