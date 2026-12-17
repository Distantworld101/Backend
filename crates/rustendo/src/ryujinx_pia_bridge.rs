//! RyuLDN-to-Sword Pia v4 virtual datagram bridge.
//!
//! Each RyuLDN member gets a loopback-only UDP endpoint. The existing Pia4Host processes
//! authenticated Sword datagrams; its replies are wrapped back into RyuLDN ProxyData frames.
use anyhow::{bail, Context, Result};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    task::JoinHandle,
};

const PROXY_DATA: u8 = 20;
const UDP_PROTOCOL: u32 = 17;
const PIA_PORT: u16 = 12345;

#[derive(Clone)]
struct Peer {
    virtual_ip: Ipv4Addr,
    internal_ip: Ipv4Addr,
    mac: [u8; 6],
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

struct Endpoint {
    port: u16,
    task: JoinHandle<()>,
}

pub(crate) struct Pia4Bridge {
    owner_id: u64,
    owner_virtual_ip: Ipv4Addr,
    owner_internal_ip: Ipv4Addr,
    owner_mac: [u8; 6],
    owner_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    peers: HashMap<u64, Peer>,
    endpoints: HashMap<u64, Endpoint>,
    source_ips: Arc<Mutex<HashMap<u64, u32>>>,
    host: crate::pia4_host::Pia4Host,
    socket: UdpSocket,
    key: [u8; 16],
    network_id: u32,
    host_constant: u64,
}

fn ip_value(ip: Ipv4Addr) -> u32 { u32::from_be_bytes(ip.octets()) }

fn constant_id(mac: [u8; 6]) -> u64 {
    ((mac[2] as u64) << 56) | ((mac[4] as u64) << 48) | ((mac[5] as u64) << 40)
        | ((mac[3] as u64) << 32) | ((mac[1] as u64) << 24) | ((mac[0] as u64) << 16)
}

fn internal_ip(slot: u8, node_id: usize) -> Result<Ipv4Addr> {
    let last = u8::try_from(node_id + 1).context("RyuLDN node index exceeds bridge range")?;
    if last == 0 { bail!("invalid RyuLDN bridge node index"); }
    Ok(Ipv4Addr::new(127, 114, slot, last))
}

fn proxy_info(source_ip: u32, source_port: u16, dest_ip: u32, dest_port: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&source_ip.to_le_bytes());
    out[4..6].copy_from_slice(&source_port.to_le_bytes());
    out[6..10].copy_from_slice(&dest_ip.to_le_bytes());
    out[10..12].copy_from_slice(&dest_port.to_le_bytes());
    out[12..16].copy_from_slice(&UDP_PROTOCOL.to_le_bytes());
    out
}

impl Pia4Bridge {
    pub(crate) async fn new(
        owner_id: u64,
        owner_mac: [u8; 6],
        owner_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        slot: u8,
        advertise: &[u8],
    ) -> Result<Self> {
        if advertise.len() < 16 { bail!("Sword advertisement is too short for Pia session derivation"); }
        let network_id = u32::from_le_bytes(advertise[0..4].try_into()?);
        let seed = u32::from_le_bytes(advertise[12..16].try_into()?);
        let game_key: &[u8; 16] = crate::pokemon_sword::PIA_GAME_KEY.as_bytes().try_into()
            .expect("Sword Pia game key is 16 bytes");
        let key = crate::pia4::session_key(game_key, seed);
        let owner_virtual_ip = Ipv4Addr::new(10, 114, 0, 1);
        let owner_internal_ip = internal_ip(slot, 0)?;
        let mode_name = std::env::var("LDN_MODE").unwrap_or_else(|_| "link-trade".into());
        let mode = crate::pokemon_sword_modes::parse_game_mode(&mode_name)
            .unwrap_or(crate::pokemon_sword_modes::GameMode::LinkTrade);
        let host = crate::pia4_host::Pia4Host::new(
            network_id, key, owner_virtual_ip, owner_mac, mode, true,
        );
        let host_constant = constant_id(owner_mac);
        let mut source_ips = HashMap::new();
        source_ips.insert(host_constant, ip_value(owner_virtual_ip));
        let socket = UdpSocket::bind(("127.0.0.1", 0)).await.context("bind RyuLDN Pia bridge UDP socket")?;
        let mut bridge = Self {
            owner_id, owner_virtual_ip, owner_internal_ip, owner_mac, owner_tx,
            peers: HashMap::new(), endpoints: HashMap::new(),
            source_ips: Arc::new(Mutex::new(source_ips)), host, socket, key, network_id, host_constant,
        };
        // The room owner is the Pia host identity. Open its virtual endpoint immediately so
        // guests can send the first application datagram without waiting for owner traffic.
        let owner_remote = bridge.ensure_endpoint(owner_id, PIA_PORT).await?;
        bridge.host.set_host_remote(owner_remote);
        Ok(bridge)
    }

    pub(crate) async fn add_member(
        &mut self,
        id: u64,
        node_id: usize,
        mac: [u8; 6],
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Result<()> {
        if id == self.owner_id { return Ok(()); }
        let virtual_ip = Ipv4Addr::new(10, 114, 0, u8::try_from(node_id + 1)?);
        let internal_ip = internal_ip(self.slot(), node_id)?;
        self.host.seat(internal_ip, virtual_ip, mac, node_id as u8)?;
        self.peers.insert(id, Peer { virtual_ip, internal_ip, mac, tx });
        self.source_ips.lock().await.insert(constant_id(mac), ip_value(virtual_ip));
        Ok(())
    }

    fn slot(&self) -> u8 {
        self.owner_internal_ip.octets()[2]
    }

    pub(crate) async fn remove_member(&mut self, id: u64) {
        if id == self.owner_id {
            if let Some(endpoint) = self.endpoints.remove(&id) {
                endpoint.task.abort();
                let _ = endpoint.task.await;
            }
            return;
        }
        if let Some(peer) = self.peers.remove(&id) {
            self.host.unseat(peer.internal_ip);
            let constant = constant_id(peer.mac);
            self.source_ips.lock().await.remove(&constant);
        }
        if let Some(endpoint) = self.endpoints.remove(&id) {
            endpoint.task.abort();
            let _ = endpoint.task.await;
        }
    }

    async fn ensure_endpoint(&mut self, id: u64, port: u16) -> Result<SocketAddr> {
        if port == 0 { bail!("RyuLDN Pia proxy source port cannot be zero"); }
        if let Some(endpoint) = self.endpoints.get(&id) {
            if endpoint.port == port {
                let ip = if id == self.owner_id { self.owner_internal_ip } else {
                    self.peers.get(&id).context("Pia bridge peer disappeared")?.internal_ip
                };
                return Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
        if let Some(old) = self.endpoints.remove(&id) {
            old.task.abort();
            let _ = old.task.await;
        }
        let (internal_ip, virtual_ip, tx) = if id == self.owner_id {
            (self.owner_internal_ip, self.owner_virtual_ip, self.owner_tx.clone())
        } else {
            let peer = self.peers.get(&id).context("Pia bridge peer is not seated")?;
            (peer.internal_ip, peer.virtual_ip, peer.tx.clone())
        };
        let socket = Arc::new(UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(internal_ip, port)))
            .await.with_context(|| format!("bind virtual Pia endpoint {internal_ip}:{port}"))?);
        let key = self.key;
        let network_id = self.network_id;
        let host_mac = self.owner_mac;
        let host_constant = self.host_constant;
        let source_ips = self.source_ips.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 65535];
            loop {
                let count = match socket.recv_from(&mut buffer).await { Ok((n, _)) => n, Err(_) => break };
                let packet = &buffer[..count];
                let source = crate::pia4::decrypt(packet, &key, network_id, host_mac)
                    .ok().and_then(|plain| crate::pia4::parse_messages(&plain).ok())
                    .and_then(|messages| messages.first().map(|message| (message.source, message.port as u16)));
                let (source_constant, _message_port) = source.unwrap_or((host_constant, PIA_PORT));
                let source_ip = source_ips.lock().await.get(&source_constant).copied()
                    .unwrap_or_else(|| ip_value(Ipv4Addr::new(10, 114, 0, 1)));
                let mut payload = Vec::with_capacity(20 + count);
                payload.extend_from_slice(&proxy_info(source_ip, PIA_PORT, ip_value(virtual_ip), port));
                payload.extend_from_slice(&(count as u32).to_le_bytes());
                payload.extend_from_slice(packet);
                if let Ok(frame) = crate::ryujinx_ldn::encode(PROXY_DATA, &payload) {
                    if tx.send(frame).is_err() { break; }
                }
            }
        });
        self.endpoints.insert(id, Endpoint { port, task });
        Ok(SocketAddr::V4(SocketAddrV4::new(internal_ip, port)))
    }

    /// Returns true when the payload was a valid Sword Pia datagram and was consumed by
    /// the bridge. Non-Pia UDP and non-UDP traffic remains on the ordinary RyuLDN proxy path.
    pub(crate) async fn handle_proxy_data(
        &mut self,
        id: u64,
        protocol: u32,
        source_port: u16,
        datagram: &[u8],
    ) -> Result<bool> {
        if protocol != UDP_PROTOCOL || source_port == 0 || datagram.len() < crate::pia4::HEADER_SIZE
            || datagram[..4] != crate::pia4::MAGIC { return Ok(false); }
        let mac = if id == self.owner_id { self.owner_mac } else {
            let Some(peer) = self.peers.get(&id) else { return Ok(false); };
            peer.mac
        };
        if crate::pia4::decrypt(datagram, &self.key, self.network_id, mac).is_err() {
            return Ok(false);
        }
        let source = self.ensure_endpoint(id, source_port).await?;
        if id == self.owner_id {
            self.host.on_host_datagram(&self.socket, datagram, source).await?;
        } else {
            self.host.on_datagram(&self.socket, datagram, source).await?;
        }
        Ok(true)
    }

    pub(crate) async fn tick(&mut self) -> Result<()> {
        self.host.tick(&self.socket).await
    }
}

impl Drop for Pia4Bridge {
    fn drop(&mut self) {
        for (_, endpoint) in self.endpoints.drain() { endpoint.task.abort(); }
    }
}
