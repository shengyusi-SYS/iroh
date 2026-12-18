//! Infrastructure events must never contain the signed key or the request URL.
#![cfg(not(target_family = "wasm"))]

use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint,
    address_lookup::{AddressLookup, AddressLookupBuilder, EndpointData, PkarrPublisher},
    endpoint::{NetReportConfig, presets},
    network_observation::{Activity, NetworkEvent, NetworkObserver, Outcome},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    time::timeout,
};

#[derive(Debug)]
struct Recorder(mpsc::UnboundedSender<NetworkEvent>);

impl NetworkObserver for Recorder {
    fn observe(&self, event: NetworkEvent) {
        self.0.send(event).ok();
    }
}

#[tokio::test]
async fn publication_reports_the_rejection_and_scheduled_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut config = NetReportConfig::default();
    config.observer = Some(Arc::new(Recorder(tx)));
    let ep = Endpoint::builder(presets::Minimal)
        .net_report_config(config)
        .bind()
        .await
        .unwrap();
    let url = format!("http://{host}/private/pkarr?secret=hidden")
        .parse()
        .unwrap();
    let publisher = PkarrPublisher::builder(url)
        .into_address_lookup(&ep)
        .unwrap();
    publisher.publish(&EndpointData::new(vec![]));
    timeout(Duration::from_secs(5), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0; 2048];
        stream.read(&mut buf).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        for outcome in [Outcome::Configured, Outcome::Started, Outcome::Http(403)] {
            let event = rx.recv().await.unwrap();
            assert_eq!(event.host, host.to_string());
            assert_eq!(event.activity, Activity::PkarrPublish);
            assert_eq!(event.outcome, outcome);
            if outcome == Outcome::Http(403) {
                assert_eq!(event.next_in, Some(Duration::from_secs(1)));
            }
        }
    })
    .await
    .unwrap();
    drop(publisher);
    ep.close().await;
}
