//! Optional, local observations of infrastructure operations.
//!
//! No endpoint identities, auth material, URL paths, DNS answers or error strings
//! are delivered. Observations do not start work or change retry policies.

use std::{fmt::Debug, sync::Arc, time::Duration};

use n0_future::time::Instant;
use url::Url;

/// The operation being observed. QUIC and HTTPS probes are observed on native targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    /// Relay connection and handshake.
    Relay,
    /// Relay HTTPS latency probe.
    Https,
    /// QUIC address discovery over IPv4.
    QadV4,
    /// QUIC address discovery over IPv6.
    QadV6,
    /// Publication of our signed address record.
    PkarrPublish,
    /// Lookup of a signed address record.
    PkarrLookup,
    /// TXT lookup for an endpoint.
    DnsLookup,
}

/// A state transition for one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A discovery service was installed, without making a request.
    Configured,
    /// The operation started executing, after any scheduling delay.
    Started,
    /// The operation finished successfully.
    Succeeded,
    /// A valid record had no transport addresses.
    NoAddress,
    /// The request returned an unsuccessful HTTP status.
    Http(u16),
    /// Unable to resolve an address for the requested family.
    ResolveFailed,
    /// Authentication was denied by the relay.
    Denied,
    /// The relay and client do not share a protocol version.
    Incompatible,
    /// The record was invalid or could not be verified.
    InvalidRecord,
    /// A deadline expired.
    TimedOut,
    /// The operation was dropped before completion (e.g. another probe won).
    Cancelled,
    /// Some other error.
    Failed,
    /// An established relay session ended normally.
    Closed,
    /// An established relay session ended with an error.
    Disconnected,
}

/// A sanitized observation. Multiple attempts may overlap on the same host.
#[derive(Debug, Clone)]
pub struct NetworkEvent {
    /// Service type.
    pub activity: Activity,
    /// Infrastructure hostname and explicit port, never the full URL.
    pub host: String,
    /// Current transition.
    pub outcome: Outcome,
    /// Time since the start of this operation.
    pub elapsed: Duration,
    /// Planned publication or retry interval, if known.
    pub next_in: Option<Duration>,
}

/// Synchronous callback invoked on network tasks. Must not block or panic.
pub trait NetworkObserver: Debug + Send + Sync + 'static {
    /// Handles a local event.
    fn observe(&self, event: NetworkEvent);
}

pub(crate) type Observer = Option<Arc<dyn NetworkObserver>>;

#[derive(Debug, Clone)]
pub(crate) struct Target {
    observer: Arc<dyn NetworkObserver>,
    activity: Activity,
    host: String,
}

impl Target {
    pub(crate) fn url(
        observer: &Observer,
        activity: Activity,
        url: &Url,
        port: Option<u16>,
    ) -> Option<Self> {
        let observer = observer.as_ref()?.clone();
        let name = url.host_str()?.trim_end_matches('.');
        let host = match port.or(url.port()) {
            Some(port) => format!("{name}:{port}"),
            None => name.to_owned(),
        };
        Some(Self {
            observer,
            activity,
            host,
        })
    }

    #[cfg(not(wasm_browser))]
    pub(crate) fn dns(observer: &Observer, origin: &str) -> Option<Self> {
        Some(Self {
            observer: observer.as_ref()?.clone(),
            activity: Activity::DnsLookup,
            host: origin.trim_end_matches('.').to_owned(),
        })
    }

    pub(crate) fn configured(target: Option<Self>) -> Option<Self> {
        if let Some(t) = &target {
            t.emit(Outcome::Configured, Duration::ZERO, None);
        }
        target
    }

    pub(crate) fn emit(&self, outcome: Outcome, elapsed: Duration, next_in: Option<Duration>) {
        self.observer.observe(NetworkEvent {
            activity: self.activity,
            host: self.host.clone(),
            outcome,
            elapsed,
            next_in,
        });
    }
}

/// Only a polled operation owns a guard. A dropped future is not a failed probe.
pub(crate) struct Attempt(Option<(Target, Instant)>);

impl Attempt {
    pub(crate) fn start(target: Option<Target>) -> Self {
        Self(target.map(|target| {
            target.emit(Outcome::Started, Duration::ZERO, None);
            (target, Instant::now())
        }))
    }

    pub(crate) fn finish(mut self, outcome: Outcome, next: Option<Duration>) {
        if let Some((target, start)) = self.0.take() {
            target.emit(outcome, start.elapsed(), next);
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some((target, start)) = self.0.take() {
            target.emit(Outcome::Cancelled, start.elapsed(), None);
        }
    }
}
