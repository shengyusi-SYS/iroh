//! One-shot STUN Binding transactions on an endpoint's existing IP transports.
//! Only matching responses complete a pending request. The calling future
//! owns the deadline, cancellation and interpretation of the candidate.
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use netwatch::UdpSocket;
use stun_types::{
    attribute::XorMappedAddress,
    message::{BINDING, Message, MessageClass, MessageHeader, MessageWriteVec, TransactionId},
    prelude::*,
};
use tokio::sync::oneshot;

use super::transports::IpConfig;

type Key = (SocketAddr, TransactionId);

pub(crate) fn valid_addr(addr: SocketAddr) -> bool {
    addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr, SocketAddr::V4(v4) if v4.ip().is_broadcast())
}

#[derive(Debug)]
pub(crate) struct Client {
    pub(crate) config: IpConfig,
    socket: Weak<UdpSocket>,
    active: AtomicUsize,
    pending: Mutex<BTreeMap<Key, oneshot::Sender<SocketAddr>>>,
}

struct Pending<'a>(&'a Client, Key);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Release);
        self.0.pending.lock().expect("poisoned").remove(&self.1);
    }
}

impl Client {
    pub(crate) fn new(config: IpConfig, socket: &Arc<UdpSocket>) -> Self {
        Self {
            config,
            socket: Arc::downgrade(socket),
            active: AtomicUsize::default(),
            pending: Mutex::default(),
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.active.load(Ordering::Acquire) == 0
    }

    pub(crate) async fn binding(&self, server: SocketAddr) -> io::Result<SocketAddr> {
        let mut request = Message::builder_request(BINDING, MessageWriteVec::new());
        request.add_fingerprint().map_err(io::Error::other)?;
        let key = (server, request.transaction_id());
        let (tx, rx) = oneshot::channel();
        self.pending.lock().expect("poisoned").insert(key, tx);
        self.active.fetch_add(1, Ordering::Release);
        let _pending = Pending(self, key);
        self.socket
            .upgrade()
            .ok_or(io::ErrorKind::NotConnected)?
            .send_to(&request.finish(), server)
            .await?;
        rx.await.map_err(io::Error::other)
    }

    pub(crate) fn receive(&self, from: SocketAddr, packet: &[u8]) {
        let Ok(header) = MessageHeader::from_bytes(packet) else {
            return;
        };
        let id = header.transaction_id();
        let key = (from, id);
        if packet.len() != usize::from(header.data_length()) + MessageHeader::LENGTH
            || !self.pending.lock().expect("poisoned").contains_key(&key)
        {
            return;
        }
        let Ok(msg) = Message::from_bytes(packet) else {
            return;
        };
        if msg.method() != BINDING || msg.class() != MessageClass::Success {
            return;
        }
        let Ok(mapped) = msg.attribute::<XorMappedAddress>() else {
            return;
        };
        let addr = mapped.addr(id);
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if addr.is_ipv4() != from.is_ipv4() || !valid_addr(addr) {
            return;
        }
        if let Some(tx) = self.pending.lock().expect("poisoned").remove(&key) {
            let _ = tx.send(addr);
        }
    }
}
