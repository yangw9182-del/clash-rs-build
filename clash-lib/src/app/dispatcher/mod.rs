mod dispatcher_impl;
mod proxy_quality;
mod statistics_manager;
mod tracked;

pub use dispatcher_impl::Dispatcher;
pub(crate) use proxy_quality::parse_proxy_id;
pub use proxy_quality::{
    ProxyQualityHistory, ProxyQualityReport, ProxyQualityStats,
};
pub use statistics_manager::{
    ClosedFlowInfo, DEFAULT_CLOSED_FLOWS_CAP, Manager as StatisticsManager,
    MemLimitMode, set_closed_flows_cap,
};
pub use tracked::{
    BoxedInstrumentedDatagram, BoxedInstrumentedStream, InstrumentedDatagram,
    InstrumentedDatagramWrapper, InstrumentedStream, InstrumentedStreamWrapper,
};

#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub use tracked::TrackCopy;
