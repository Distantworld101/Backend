//! Ryujinx RyuLDN TCP matchmaking/control protocol.
//!
//! Kept separate from the Switch ldn_mitm listener. This module implements the RLDN
//! 10-byte little-endian header and the room-control messages; game UDP proxying is a
//! separate transport phase.

use anyhow::{bail, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Mutex},
};

pub(crate) const MAGIC: u32 = 0x4e44_4c52; // "RLDN" little-endian
pub(crate) const VERSION: u8 = 1;
pub(crate) const HEADER_LEN: usize = 10;
pub(crate) const MAX_PACKET_SIZE: usize = 131_072;
pub(crate) const MAX_PAYLOAD_SIZE: usize = MAX_PACKET_SIZE - HEADER_LEN;

const PORT: u16 = 24872;
const NETWORK_INFO_SIZE: usize = 0x480;
const NODE_SIZE: usize = 0x40;
const NODE_COUNT_MAX: usize = 8;
const NETWORK_ID_SESSION: usize = 0x10;
const COMMON_MAC: usize = 0x20;
const COMMON_SSID: usize = 0x26;
const COMMON_CHANNEL: usize = 0x48;
const COMMON_NETWORK_TYPE: usize = 0x4b;
const LDN_SECURITY_MODE: usize = 0x60;
const LDN_ACCEPT_POLICY: usize = 0x62;
const LDN_NODE_COUNT_MAX: usize = 0x66;
const LDN_NODE_COUNT: usize = 0x67;
const LDN_NODES: usize = 0x68;
const LDN_ADVERTISE_SIZE: usize = 0x26a;
const LDN_ADVERTISE_DATA: usize = 0x26c;

// RyuLDN PacketId values (Ryubing/LdnServer Network/Types/PacketId.cs).
const INITIALIZE: u8 = 0;
const PASSPHRASE: u8 = 1;
const CREATE_ACCESS_POINT: u8 = 2;
const CREATE_ACCESS_POINT_PRIVATE: u8 = 3;
const EXTERNAL_PROXY: u8 = 4;
const EXTERNAL_PROXY_TOKEN: u8 = 5;
const EXTERNAL_PROXY_STATE: u8 = 6;
const SYNC_NETWORK: u8 = 7;
const REJECT: u8 = 8;
const REJECT_REPLY: u8 = 9;
const SCAN: u8 = 10;
const SCAN_REPLY: u8 = 11;
const SCAN_REPLY_END: u8 = 12;
const CONNECT: u8 = 13;
const CONNECT_PRIVATE: u8 = 14;
const CONNECTED: u8 = 15;
const DISCONNECT: u8 = 16;
const PROXY_CONFIG: u8 = 17;
const PROXY_CONNECT: u8 = 18;
const PROXY_CONNECT_REPLY: u8 = 19;
const PROXY_DATA: u8 = 20;
const PROXY_DISCONNECT: u8 = 21;
const SET_ACCEPT_POLICY: u8 = 22;
const SET_ADVERTISE_DATA: u8 = 23;
const PING: u8 = 254;
const NETWORK_ERROR: u8 = 255;

const ERR_TOO_MANY_PLAYERS: i32 = 2;
const ERR_VERSION_TOO_LOW: i32 = 3;
const ERR_VERSION_TOO_HIGH: i32 = 4;
const ERR_CONNECT_FAILURE: i32 = 5;
const ERR_CONNECT_NOT_FOUND: i32 = 6;
const ERR_CONNECT_REJECTED: i32 = 8;
const ERR_UNKNOWN: i32 = -1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    pub packet_type: u8,
    pub payload: Vec<u8>,
}

/// Incremental TCP decoder: reads may split a frame or contain several frames.
#[derive(Default)]
pub(crate) struct Decoder {
    buffer: Vec<u8>,
}

impl Decoder {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<Packet>> {
        if self.buffer.len().saturating_add(bytes.len()) > MAX_PACKET_SIZE * 2 {
            bail!("RyuLDN receive buffer limit exceeded");
        }
        self.buffer.extend_from_slice(bytes);
        let mut packets = Vec::new();

        loop {
            if self.buffer.len() < HEADER_LEN {
                break;
            }
            let magic = u32::from_le_bytes(self.buffer[0..4].try_into()?);
            if magic != MAGIC {
                bail!("invalid RyuLDN magic");
            }
            let packet_type = self.buffer[4];
            let version = self.buffer[5];
            if version != VERSION {
                bail!("unsupported RyuLDN protocol version {version}");
            }
            let payload_len = i32::from_le_bytes(self.buffer[6..10].try_into()?);
            if payload_len < 0 || payload_len as usize > MAX_PAYLOAD_SIZE {
                bail!("invalid RyuLDN payload length {payload_len}");
            }
            let frame_len = HEADER_LEN + payload_len as usize;
            if self.buffer.len() < frame_len {
                break;
            }
            let payload = self.buffer[HEADER_LEN..frame_len].to_vec();
            self.buffer.drain(..frame_len);
            packets.push(Packet { packet_type, payload });
        }
        Ok(packets)
    }

    pub(crate) fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}

pub(crate) fn encode(packet_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        bail!("RyuLDN payload exceeds maximum size");
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(packet_type);
    out.push(VERSION);
    out.extend_from_slice(&(payload.len() as i32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn error_packet(code: i32) -> Vec<u8> {
    encode(NETWORK_ERROR, &code.to_le_bytes()).expect("fixed RyuLDN error packet")
}

fn read_c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_owned()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(8) {
        let value = crate::util::random_u64().to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
    out
}

fn node_mac() -> [u8; 6] {
    let mut mac = random_bytes::<6>();
    mac[0] = (mac[0] | 0x02) & 0xfe; // locally administered unicast
    mac
}

fn node_ip(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 114, 0, index as u8 + 1)
}

fn put_node(info: &mut [u8], index: usize, name: &[u8; 33], mac: &[u8; 6], version: u16) {
    let start = LDN_NODES + index * NODE_SIZE;
    info[start..start + NODE_SIZE].fill(0);
    let ip = node_ip(index).octets();
    info[start..start + 4].copy_from_slice(&ip.into_iter().rev().collect::<Vec<_>>());
    info[start + 4..start + 10].copy_from_slice(mac);
    info[start + 0x0a] = index as u8;
    info[start + 0x0b] = 1;
    info[start + 0x0c..start + 0x0c + 33].copy_from_slice(name);
    info[start + 0x2e..start + 0x30].copy_from_slice(&version.to_le_bytes());
}

fn make_network_info(
    request: &[u8],
    private: bool,
    name: &[u8; 33],
    mac: &[u8; 6],
) -> Result<(Vec<u8>, [u8; 16], String)> {
    // CreateAccessPoint: SecurityConfig(0x44), UserConfig(0x30), NetworkConfig(0x20),
    // RyuNetworkConfig(0x28), then variable advertise data. Private AP inserts
    // SecurityParameter(0x20) after SecurityConfig.
    let (user_at, network_at, advertise_at) = if private {
        (0x64, 0x94, 0xdc)
    } else {
        (0x44, 0x74, 0xbc)
    };
    if request.len() < advertise_at {
        bail!("RyuLDN CreateAccessPoint payload shorter than fixed structure");
    }
    let advertise = &request[advertise_at..];
    if advertise.len() > 384 {
        bail!("RyuLDN advertisement exceeds 384 bytes");
    }

    let mut session_id = if private {
        request.get(0x54..0x64).context("private AP missing session ID")?.try_into()?
    } else {
        random_bytes::<16>()
    };
    if session_id.iter().all(|b| *b == 0) {
        session_id = random_bytes::<16>();
    }

    let network = &request[network_at..network_at + 0x20];
    let security_mode = u16::from_le_bytes(request[0..2].try_into()?);
    let channel = u16::from_le_bytes(network[0x10..0x12].try_into()?);
    let max_nodes = network[0x12].clamp(2, NODE_COUNT_MAX as u8);
    let version = u16::from_le_bytes(network[0x14..0x16].try_into()?);

    let mut info = vec![0u8; NETWORK_INFO_SIZE];
    info[0..8].copy_from_slice(&network[0..8]); // LocalCommunicationId
    info[10..12].copy_from_slice(&network[10..12]); // SceneId
    info[NETWORK_ID_SESSION..NETWORK_ID_SESSION + 16].copy_from_slice(&session_id);
    info[COMMON_MAC..COMMON_MAC + 6].copy_from_slice(mac);

    // The RyuLDN reference server uses this fixed SSID for its virtual access points.
    let ssid = b"12345678123456781234567812345678";
    info[COMMON_SSID] = ssid.len() as u8;
    info[COMMON_SSID + 1..COMMON_SSID + 1 + ssid.len()].copy_from_slice(ssid);
    info[COMMON_CHANNEL..COMMON_CHANNEL + 2].copy_from_slice(&channel.to_le_bytes());
    info[0x4a] = 3;
    info[COMMON_NETWORK_TYPE] = 2;
    info[LDN_SECURITY_MODE..LDN_SECURITY_MODE + 2].copy_from_slice(&security_mode.to_le_bytes());
    info[LDN_ACCEPT_POLICY] = 0;
    info[LDN_NODE_COUNT_MAX] = max_nodes;
    info[LDN_NODE_COUNT] = 1;
    put_node(&mut info, 0, name, mac, version);
    info[LDN_ADVERTISE_SIZE..LDN_ADVERTISE_SIZE + 2]
        .copy_from_slice(&(advertise.len() as u16).to_le_bytes());
    info[LDN_ADVERTISE_DATA..LDN_ADVERTISE_DATA + advertise.len()].copy_from_slice(advertise);

    let _ = user_at; // UserConfig is copied into the room owner node by create_room.
    Ok((info, session_id, String::new()))
}

#[derive(Clone)]
struct Member {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    node_id: usize,
}

struct Room {
    info: Vec<u8>,
    owner: u64,
    passphrase: String,
    members: BTreeMap<u64, Member>,
    proxy_connections: BTreeSet<ProxyInfo>,
    bridge_slot: u8,
    pia_bridge: Option<crate::ryujinx_pia_bridge::Pia4Bridge>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProxyInfo {
    source_ip: u32,
    source_port: u16,
    dest_ip: u32,
    dest_port: u16,
    protocol: u32,
}

impl ProxyInfo {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 { bail!("short RyuLDN ProxyInfo"); }
        Ok(Self {
            source_ip: u32::from_le_bytes(bytes[0..4].try_into()?),
            source_port: u16::from_le_bytes(bytes[4..6].try_into()?),
            dest_ip: u32::from_le_bytes(bytes[6..10].try_into()?),
            dest_port: u16::from_le_bytes(bytes[10..12].try_into()?),
            protocol: u32::from_le_bytes(bytes[12..16].try_into()?),
        })
    }
    fn write(self, bytes: &mut [u8]) {
        bytes[0..4].copy_from_slice(&self.source_ip.to_le_bytes());
        bytes[4..6].copy_from_slice(&self.source_port.to_le_bytes());
        bytes[6..10].copy_from_slice(&self.dest_ip.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.dest_port.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.protocol.to_le_bytes());
    }
}

fn ip_value(ip: Ipv4Addr) -> u32 { u32::from_be_bytes(ip.octets()) }
fn proxy_config(node_id: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&ip_value(node_ip(node_id)).to_le_bytes());
    out.extend_from_slice(&0xffff_0000u32.to_le_bytes());
    out
}

fn proxy_disconnect_payload(info: ProxyInfo, reason: i32) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    info.write(&mut out[..16]);
    out[16..20].copy_from_slice(&reason.to_le_bytes());
    out
}

#[derive(Default)]
struct ServerState {
    rooms: HashMap<[u8; 16], Room>,
    next_bridge_slot: u8,
}

fn allocate_bridge_slot(state: &mut ServerState) -> Result<u8> {
    for _ in 0..254 {
        state.next_bridge_slot = state.next_bridge_slot.wrapping_add(1);
        if state.next_bridge_slot == 0 { state.next_bridge_slot = 1; }
        let candidate = state.next_bridge_slot;
        if !state.rooms.values().any(|room| room.bridge_slot == candidate) {
            return Ok(candidate);
        }
    }
    bail!("RyuLDN Sword bridge room address pool exhausted")
}

struct Client {
    id: u64,
    initialized: bool,
    mac: [u8; 6],
    name: [u8; 33],
    passphrase: String,
    room: Option<[u8; 16]>,
}

impl Client {
    fn new(id: u64) -> Self {
        Self {
            id,
            initialized: false,
            mac: node_mac(),
            name: [0; 33],
            passphrase: String::new(),
            room: None,
        }
    }
}

fn send_to(member: &Member, kind: u8, payload: &[u8]) {
    if let Ok(bytes) = encode(kind, payload) {
        let _ = member.tx.send(bytes);
    }
}

fn send_network_error(tx: &mpsc::UnboundedSender<Vec<u8>>, code: i32) {
    let _ = tx.send(error_packet(code));
}

async fn leave_room(client: &mut Client, state: &Arc<Mutex<ServerState>>) {
    let Some(session) = client.room.take() else { return; };
    let mut state = state.lock().await;
    let Some(room) = state.rooms.get_mut(&session) else { return; };
    let leaving = room.members.get(&client.id).map(|m| ip_value(node_ip(m.node_id)));
    if let Some(bridge) = room.pia_bridge.as_mut() { bridge.remove_member(client.id); }
    if let Some(leaving_ip) = leaving {
        let affected: Vec<ProxyInfo> = room.proxy_connections.iter().copied()
            .filter(|link| link.source_ip == leaving_ip || link.dest_ip == leaving_ip).collect();
        for link in &affected {
            let (peer_ip, notify) = if link.source_ip == leaving_ip {
                (link.dest_ip, *link)
            } else {
                (link.source_ip, ProxyInfo {
                    source_ip: link.dest_ip, source_port: link.dest_port,
                    dest_ip: link.source_ip, dest_port: link.source_port,
                    protocol: link.protocol,
                })
            };
            if let Some(peer) = room.members.values().find(|m| ip_value(node_ip(m.node_id)) == peer_ip) {
                send_to(peer, PROXY_DISCONNECT, &proxy_disconnect_payload(notify, 0));
            }
            room.proxy_connections.remove(link);
        }
    }

    if room.owner == client.id {
        let room = state.rooms.remove(&session).expect("room existed");
        for member in room.members.values() {
            send_network_error(&member.tx, ERR_CONNECT_NOT_FOUND);
        }
        return;
    }

    if let Some(member) = room.members.remove(&client.id) {
        let at = LDN_NODES + member.node_id * NODE_SIZE;
        room.info[at..at + NODE_SIZE].fill(0);
        room.info[at + 0x0a] = member.node_id as u8;
        room.info[LDN_NODE_COUNT] = room.info[LDN_NODES..LDN_NODES + NODE_COUNT_MAX * NODE_SIZE]
            .chunks_exact(NODE_SIZE)
            .filter(|node| node[0x0b] != 0)
            .count() as u8;
        let info = room.info.clone();
        for peer in room.members.values() {
            send_to(peer, SYNC_NETWORK, &info);
        }
    }
}

async fn create_room(
    client: &mut Client,
    payload: &[u8],
    private: bool,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    state: &Arc<Mutex<ServerState>>,
) -> Result<()> {
    if !client.initialized {
        send_network_error(tx, ERR_CONNECT_FAILURE);
        return Ok(());
    }
    let user_offset = if private { 0x64 } else { 0x44 };
    let advertise_at = if private { 0xdc } else { 0xbc };
    let minimum_len = advertise_at;
    if payload.len() < minimum_len {
        send_network_error(tx, ERR_UNKNOWN);
        return Ok(());
    }
    leave_room(client, state).await;
    client.name.copy_from_slice(&payload[user_offset..user_offset + 33]);
    let (info, session, _security_passphrase) = match make_network_info(payload, private, &client.name, &client.mac) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(error=%e, "invalid RyuLDN create-access-point payload");
            send_network_error(tx, ERR_UNKNOWN);
            return Ok(());
        }
    };
    let mut members = BTreeMap::new();
    members.insert(client.id, Member { tx: tx.clone(), node_id: 0 });
    let local_comm_id = u64::from_le_bytes(info[0..8].try_into()?);
    let is_sword = local_comm_id == crate::pokemon_sword_modes::LOCAL_COMMUNICATION_ID;
    let bridge_slot = if is_sword {
        let mut guard = state.lock().await;
        allocate_bridge_slot(&mut guard)?
    } else { 0 };
    let advertise = &payload[advertise_at..];
    let pia_bridge = if is_sword {
        Some(crate::ryujinx_pia_bridge::Pia4Bridge::new(
            client.id, client.mac, tx.clone(), bridge_slot, advertise,
        ).await?)
    } else { None };
    let room = Room {
        info: info.clone(), owner: client.id, passphrase: client.passphrase.clone(), members,
        proxy_connections: BTreeSet::new(), bridge_slot, pia_bridge,
    };
    state.lock().await.rooms.insert(session, room);
    client.room = Some(session);
    send_to(&Member { tx: tx.clone(), node_id: 0 }, PROXY_CONFIG, &proxy_config(0));
    send_to(&Member { tx: tx.clone(), node_id: 0 }, CONNECTED, &info);
    tracing::info!(client_id=client.id, session=%session.iter().map(|b|format!("{b:02x}")).collect::<String>(), "RyuLDN room created");
    Ok(())
}

async fn scan_rooms(
    client: &Client,
    payload: &[u8],
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    state: &Arc<Mutex<ServerState>>,
) -> Result<()> {
    if payload.len() != 0x60 {
        send_network_error(tx, ERR_UNKNOWN);
        return Ok(());
    }
    // ScanFilter is 0x60 bytes with Pack=8: NetworkId(0x20), NetworkType(u32),
    // MacAddress(6), Ssid(0x22), Reserved(16), ScanFilterFlag(u8), tail padding.
    let flags = payload[0x5c];
    let rooms = state.lock().await;
    for (session, room) in &rooms.rooms {
        if room.passphrase != client.passphrase || room.owner == client.id {
            continue;
        }
        let info = &room.info;
        if flags & 0x01 != 0 && info[0..8] != payload[0..8] { continue; }
        if flags & 0x20 != 0 && info[10..12] != payload[10..12] { continue; }
        if flags & 0x02 != 0 && session.as_slice() != &payload[0x10..0x20] { continue; }
        if flags & 0x04 != 0 {
            let requested_type = u32::from_le_bytes(payload[0x20..0x24].try_into()?) as u8;
            if info[COMMON_NETWORK_TYPE] != requested_type { continue; }
        }
        if flags & 0x10 != 0 {
            let ssid_len = payload[0x2a].min(33) as usize;
            if info[COMMON_SSID] as usize != ssid_len
                || info[COMMON_SSID + 1..COMMON_SSID + 1 + ssid_len] != payload[0x2b..0x2b + ssid_len]
            { continue; }
        }
        if info[LDN_ACCEPT_POLICY] == 1 || info[LDN_NODE_COUNT] == 0 { continue; }
        let _ = tx.send(encode(SCAN_REPLY, info)?);
    }
    let _ = tx.send(encode(SCAN_REPLY_END, &[])?);
    Ok(())
}

async fn connect_room(
    client: &mut Client,
    payload: &[u8],
    private: bool,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    state: &Arc<Mutex<ServerState>>,
) -> Result<()> {
    const USER_OFFSET: usize = 0x44;
    const VERSION_OFFSET: usize = 0x74;
    const NETWORK_INFO_OFFSET: usize = 0x7c;
    let expected_len = if private { 0xbc } else { 0x4fc };
    if !client.initialized || payload.len() != expected_len {
        send_network_error(tx, ERR_CONNECT_FAILURE);
        return Ok(());
    }
    leave_room(client, state).await;
    let (user_offset, version_offset, session): (usize, usize, [u8; 16]) = if private {
        let session = payload[0x54..0x64].try_into()?;
        (0x64, 0x94, session)
    } else {
        let requested_info = &payload[NETWORK_INFO_OFFSET..NETWORK_INFO_OFFSET + NETWORK_INFO_SIZE];
        let session = requested_info[NETWORK_ID_SESSION..NETWORK_ID_SESSION + 16].try_into()?;
        (USER_OFFSET, VERSION_OFFSET, session)
    };
    let mut name = [0u8; 33];
    name.copy_from_slice(&payload[user_offset..user_offset + 33]);
    let version = u32::from_le_bytes(payload[version_offset..version_offset + 4].try_into()?) as u16;

    let mut state = state.lock().await;
    let Some(room) = state.rooms.get_mut(&session) else {
        send_network_error(tx, ERR_CONNECT_NOT_FOUND);
        return Ok(());
    };
    let host_version = u16::from_le_bytes(room.info[LDN_NODES + 0x2e..LDN_NODES + 0x30].try_into()?);
    if version > host_version {
        send_network_error(tx, ERR_VERSION_TOO_HIGH);
        return Ok(());
    }
    if version < host_version {
        send_network_error(tx, ERR_VERSION_TOO_LOW);
        return Ok(());
    }
    if room.info[LDN_NODE_COUNT] >= room.info[LDN_NODE_COUNT_MAX] {
        send_network_error(tx, ERR_TOO_MANY_PLAYERS);
        return Ok(());
    }
    let Some(index) = (1..room.info[LDN_NODE_COUNT_MAX] as usize)
        .find(|i| room.info[LDN_NODES + i * NODE_SIZE + 0x0b] == 0) else {
        send_network_error(tx, ERR_TOO_MANY_PLAYERS);
        return Ok(());
    };
    client.name = name;
    let node = Member { tx: tx.clone(), node_id: index };
    put_node(&mut room.info, index, &client.name, &client.mac, version);
    room.info[LDN_NODE_COUNT] = room.info[LDN_NODE_COUNT].saturating_add(1);
    room.members.insert(client.id, node);
    if let Some(bridge) = room.pia_bridge.as_mut() {
        bridge.add_member(client.id, index, client.mac, tx.clone()).await?;
    }
    client.room = Some(session);

    let info = room.info.clone();
    let peers: Vec<Member> = room.members.values().cloned().collect();
    send_to(room.members.get(&client.id).expect("inserted member"), PROXY_CONFIG, &proxy_config(index));
    send_to(room.members.get(&client.id).expect("inserted member"), CONNECTED, &info);
    for peer in peers {
        send_to(&peer, SYNC_NETWORK, &info);
    }
    tracing::info!(client_id=client.id,node_id=index,"RyuLDN client joined room");
    Ok(())
}

async fn route_proxy_packet(
    client: &Client,
    packet_type: u8,
    payload: &[u8],
    state: &Arc<Mutex<ServerState>>,
) -> Result<()> {
    let Some(session) = client.room else { return Ok(()); };
    let header_size = if packet_type == PROXY_DATA { 20 } else if packet_type == PROXY_DISCONNECT { 20 } else { 16 };
    if payload.len() < header_size { bail!("short RyuLDN proxy packet"); }
    let mut info = ProxyInfo::parse(payload)?;
    if !matches!(info.protocol, 6 | 17) { bail!("unsupported RyuLDN proxy protocol {}", info.protocol); }
    if packet_type == PROXY_DATA {
        let data_len = u32::from_le_bytes(payload[16..20].try_into()?) as usize;
        if data_len != payload.len() - 20 { bail!("RyuLDN ProxyData length mismatch"); }
    } else if packet_type == PROXY_DISCONNECT && payload.len() != 20 {
        bail!("invalid RyuLDN ProxyDisconnect length");
    } else if packet_type != PROXY_DATA && payload.len() != 16 && packet_type != PROXY_DISCONNECT {
        bail!("invalid RyuLDN proxy control packet length");
    }

    let mut state = state.lock().await;
    let Some(room) = state.rooms.get_mut(&session) else { return Ok(()); };
    let Some(sender) = room.members.get(&client.id) else { return Ok(()); };
    let sender_ip = ip_value(node_ip(sender.node_id));
    if info.source_ip == 0 { info.source_ip = sender_ip; }
    if info.source_ip != sender_ip { bail!("RyuLDN proxy source IP does not belong to sender"); }

    let broadcast = info.dest_ip == 0xffff_ffff || info.dest_ip == 0x0a72_ffff || info.dest_ip == 0xc0a8_00ff;
    let targets: Vec<Member> = if broadcast {
        room.members.iter().filter(|(id, _)| **id != client.id).map(|(_, member)| member.clone()).collect()
    } else {
        room.members.values().filter(|member| ip_value(node_ip(member.node_id)) == info.dest_ip)
            .cloned().collect()
    };
    if targets.is_empty() { return Ok(()); }

    if packet_type == PROXY_DATA {
        if let Some(bridge) = room.pia_bridge.as_mut() {
            if bridge.handle_proxy_data(client.id, info.protocol, info.source_port, &payload[20..]).await? {
                return Ok(());
            }
        }
    }
    let mut forwarded = payload.to_vec();
    info.write(&mut forwarded[..16]);
    match packet_type {
        PROXY_CONNECT => { room.proxy_connections.insert(info); }
        PROXY_DISCONNECT => {
            room.proxy_connections.remove(&info);
            let reverse = ProxyInfo { source_ip: info.dest_ip, source_port: info.dest_port,
                dest_ip: info.source_ip, dest_port: info.source_port, protocol: info.protocol };
            room.proxy_connections.remove(&reverse);
        }
        _ => {}
    }
    for target in targets { send_to(&target, packet_type, &forwarded); }
    Ok(())
}

async fn handle_packet(
    client: &mut Client,
    packet: Packet,
    tx: &mpsc::UnboundedSender<Vec<u8>>,
    state: &Arc<Mutex<ServerState>>,
) -> Result<bool> {
    match packet.packet_type {
        INITIALIZE => {
            if packet.payload.len() != 0x16 {
                send_network_error(tx, ERR_UNKNOWN);
                return Ok(false);
            }
            if !client.initialized {
                let mut response = packet.payload;
                response[..16].copy_from_slice(&random_bytes::<16>());
                response[16..22].copy_from_slice(&client.mac);
                client.initialized = true;
                let _ = tx.send(encode(INITIALIZE, &response)?);
            }
        }
        PASSPHRASE => {
            if packet.payload.len() != 0x80 {
                send_network_error(tx, ERR_UNKNOWN);
            } else {
                let passphrase = read_c_string(&packet.payload);
                client.passphrase = if passphrase.is_empty()
                    || (passphrase.len() == 16
                        && passphrase.starts_with("Ryujinx-")
                        && passphrase[8..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
                {
                    passphrase
                } else {
                    String::new()
                };
            }
        }
        CREATE_ACCESS_POINT => create_room(client, &packet.payload, false, tx, state).await?,
        CREATE_ACCESS_POINT_PRIVATE => create_room(client, &packet.payload, true, tx, state).await?,
        SCAN => scan_rooms(client, &packet.payload, tx, state).await?,
        CONNECT => connect_room(client, &packet.payload, false, tx, state).await?,
        CONNECT_PRIVATE => connect_room(client, &packet.payload, true, tx, state).await?,
        SET_ACCEPT_POLICY => {
            if packet.payload.len() != 1 {
                send_network_error(tx, ERR_UNKNOWN);
            } else if let Some(session) = client.room {
                let mut state = state.lock().await;
                if let Some(room) = state.rooms.get_mut(&session) {
                    room.info[LDN_ACCEPT_POLICY] = packet.payload[0].min(3);
                    let info = room.info.clone();
                    for member in room.members.values() {
                        send_to(member, SYNC_NETWORK, &info);
                    }
                }
            }
        }
        SET_ADVERTISE_DATA => {
            if packet.payload.len() > 384 {
                send_network_error(tx, ERR_UNKNOWN);
            } else if let Some(session) = client.room {
                let mut state = state.lock().await;
                if let Some(room) = state.rooms.get_mut(&session) {
                    room.info[LDN_ADVERTISE_SIZE..LDN_ADVERTISE_SIZE + 2]
                        .copy_from_slice(&(packet.payload.len() as u16).to_le_bytes());
                    room.info[LDN_ADVERTISE_DATA..LDN_ADVERTISE_DATA + 384].fill(0);
                    room.info[LDN_ADVERTISE_DATA..LDN_ADVERTISE_DATA + packet.payload.len()]
                        .copy_from_slice(&packet.payload);
                    let info = room.info.clone();
                    for member in room.members.values() {
                        send_to(member, SYNC_NETWORK, &info);
                    }
                }
            }
        }
        REJECT => {
            if packet.payload.len() != 8 {
                send_network_error(tx, ERR_UNKNOWN);
            } else if let Some(session) = client.room {
                let node_id = u32::from_le_bytes(packet.payload[0..4].try_into()?) as usize;
                let mut state = state.lock().await;
                if let Some(room) = state.rooms.get_mut(&session) {
                    if room.owner != client.id || node_id == 0 {
                        send_network_error(tx, ERR_CONNECT_REJECTED);
                    } else if let Some((member_id, member)) = room.members.iter()
                        .find(|(_, member)| member.node_id == node_id)
                        .map(|(id, member)| (*id, member.clone()))
                    {
                        send_network_error(&member.tx, ERR_CONNECT_REJECTED);
                        let removed_ip = ip_value(node_ip(node_id));
                        if let Some(bridge) = room.pia_bridge.as_mut() { bridge.remove_member(member_id); }
                        let affected: Vec<ProxyInfo> = room.proxy_connections.iter().copied()
                            .filter(|link| link.source_ip == removed_ip || link.dest_ip == removed_ip).collect();
                        for link in affected {
                            let (peer_ip, notify) = if link.source_ip == removed_ip {
                                (link.dest_ip, link)
                            } else {
                                (link.source_ip, ProxyInfo {
                                    source_ip: link.dest_ip, source_port: link.dest_port,
                                    dest_ip: link.source_ip, dest_port: link.source_port,
                                    protocol: link.protocol,
                                })
                            };
                            if let Some(peer) = room.members.values().find(|m| ip_value(node_ip(m.node_id)) == peer_ip) {
                                send_to(peer, PROXY_DISCONNECT, &proxy_disconnect_payload(notify, 0));
                            }
                            room.proxy_connections.remove(&link);
                        }
                        room.members.remove(&member_id);
                        let at = LDN_NODES + node_id * NODE_SIZE;
                        room.info[at..at + NODE_SIZE].fill(0);
                        room.info[at + 0x0a] = node_id as u8;
                        room.info[LDN_NODE_COUNT] = room.info[LDN_NODES..LDN_NODES + NODE_COUNT_MAX * NODE_SIZE]
                            .chunks_exact(NODE_SIZE).filter(|n| n[0x0b] != 0).count() as u8;
                        let info = room.info.clone();
                        for peer in room.members.values() { send_to(peer, SYNC_NETWORK, &info); }
                    }
                }
            }
            let _ = tx.send(encode(REJECT_REPLY, &[])?);
        }
        REJECT_REPLY => {}
        PROXY_CONNECT | PROXY_CONNECT_REPLY | PROXY_DATA | PROXY_DISCONNECT => {
            if let Err(error) = route_proxy_packet(client, packet.packet_type, &packet.payload, state).await {
                tracing::debug!(client_id=client.id,packet_type=packet.packet_type,error=%error,"rejected RyuLDN proxy packet");
            }
        }
        DISCONNECT => leave_room(client, state).await,
        PING => {
            if packet.payload.len() != 2 {
                send_network_error(tx, ERR_UNKNOWN);
            } else {
                let _ = tx.send(encode(PING, &packet.payload)?);
            }
        }
        EXTERNAL_PROXY | EXTERNAL_PROXY_TOKEN | EXTERNAL_PROXY_STATE => {
            // The external/direct P2P negotiation is intentionally deferred to the
            // proxy transport phase. The room-control TCP connection remains valid.
            tracing::debug!(packet_type=packet.packet_type, "RyuLDN external proxy message deferred");
        }
        SYNC_NETWORK | SCAN_REPLY | SCAN_REPLY_END | CONNECTED | NETWORK_ERROR => {
            tracing::debug!(packet_type=packet.packet_type, "ignored server-to-client RyuLDN packet");
        }
        _ => {
            tracing::debug!(packet_type=packet.packet_type, "unknown RyuLDN packet ignored");
        }
    }
    Ok(true)
}

async fn serve_client(stream: TcpStream, peer: SocketAddr, state: Arc<Mutex<ServerState>>, next_id: Arc<AtomicU64>) -> Result<()> {
    let id = next_id.fetch_add(1, Ordering::Relaxed);
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer_task = tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

    let mut client = Client::new(id);
    let mut decoder = Decoder::default();
    let mut buffer = [0u8; 8192];
    let result = loop {
        let count = match reader.read(&mut buffer).await {
            Ok(0) => break Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(error.into()),
        };
        let packets = match decoder.push(&buffer[..count]) {
            Ok(packets) => packets,
            Err(error) => break Err(error),
        };
        let mut packet_error = None;
        for packet in packets {
            if let Err(error) = handle_packet(&mut client, packet, &tx, &state).await {
                packet_error = Some(error);
                break;
            }
        }
        if let Some(error) = packet_error {
            break Err(error);
        }
        if decoder.buffered_len() > MAX_PACKET_SIZE {
            break Err(anyhow::anyhow!("RyuLDN frame buffer exceeded limit"));
        }
    };
    leave_room(&mut client, &state).await;
    drop(tx);
    writer_task.abort();
    tracing::debug!(%peer,client_id=id,"RyuLDN TCP client disconnected");
    result
}

/// Run the RyuLDN TCP matchmaking listener. Game datagram proxying is deliberately separate.
pub(crate) async fn run() -> Result<()> {
    let bind = std::env::var("RYUJINX_LDN_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("RYUJINX_LDN_PORT")
        .unwrap_or_else(|_| PORT.to_string())
        .parse()
        .context("RYUJINX_LDN_PORT must be a valid TCP port")?;
    let listener = TcpListener::bind((bind.as_str(), port))
        .await
        .with_context(|| format!("bind RyuLDN TCP listener {bind}:{port}"))?;
    let state = Arc::new(Mutex::new(ServerState::default()));
    let next_id = Arc::new(AtomicU64::new(1));
    let bridge_tick_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
        loop {
            tick.tick().await;
            let mut state = bridge_tick_state.lock().await;
            for room in state.rooms.values_mut() {
                if let Some(bridge) = room.pia_bridge.as_mut() {
                    if let Err(error) = bridge.tick().await {
                        tracing::debug!(error=%error,"RyuLDN Sword Pia bridge tick failed");
                    }
                }
            }
        }
    });
    tracing::info!(%bind,port,"RyuLDN matchmaking TCP listener ready");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        let next_id = next_id.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_client(stream, peer, state, next_id).await {
                tracing::debug!(%peer,error=%error,"RyuLDN client session ended");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_info_roundtrips_all_endpoint_fields() {
        let info = ProxyInfo { source_ip: 0x0a72_0002, source_port: 12345,
            dest_ip: 0x0a72_0001, dest_port: 54321, protocol: 17 };
        let mut bytes = [0u8; 16];
        info.write(&mut bytes);
        assert_eq!(ProxyInfo::parse(&bytes).unwrap(), info);
    }

    #[test]
    fn proxy_config_advertises_virtual_ip_and_subnet_in_wire_order() {
        assert_eq!(proxy_config(0), [1, 0, 114, 10, 0, 0, 255, 255]);
        assert_eq!(proxy_config(1), [2, 0, 114, 10, 0, 0, 255, 255]);
    }

    #[test]
    fn header_matches_rldn_wire_layout() {
        let bytes = encode(SCAN, &[1, 2, 3]).unwrap();
        assert_eq!(&bytes[..4], b"RLDN");
        assert_eq!(bytes[4], SCAN);
        assert_eq!(bytes[5], VERSION);
        assert_eq!(i32::from_le_bytes(bytes[6..10].try_into().unwrap()), 3);
        assert_eq!(HEADER_LEN, 10);
    }

    #[test]
    fn decoder_handles_split_header_and_payload() {
        let encoded = encode(SCAN, b"ryujinx").unwrap();
        let mut decoder = Decoder::default();
        assert!(decoder.push(&encoded[..4]).unwrap().is_empty());
        assert!(decoder.push(&encoded[4..12]).unwrap().is_empty());
        let packets = decoder.push(&encoded[12..]).unwrap();
        assert_eq!(packets, vec![Packet { packet_type: SCAN, payload: b"ryujinx".to_vec() }]);
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn decoder_handles_multiple_packets_in_one_read() {
        let mut bytes = encode(INITIALIZE, b"init").unwrap();
        bytes.extend_from_slice(&encode(SCAN, b"scan").unwrap());
        let mut decoder = Decoder::default();
        let packets = decoder.push(&bytes).unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].packet_type, INITIALIZE);
        assert_eq!(packets[1].packet_type, SCAN);
    }

    #[test]
    fn decoder_rejects_bad_magic_version_and_lengths() {
        assert!(Decoder::default().push(b"NOPE\x00\x01\x00\x00\x00\x00").is_err());
        let mut bad_version = encode(INITIALIZE, &[]).unwrap();
        bad_version[5] = 2;
        assert!(Decoder::default().push(&bad_version).is_err());
        let mut bad_length = encode(INITIALIZE, &[]).unwrap();
        bad_length[6..10].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(Decoder::default().push(&bad_length).is_err());
    }

    #[test]
    fn encode_rejects_oversized_payload() {
        assert!(encode(INITIALIZE, &vec![0; MAX_PAYLOAD_SIZE + 1]).is_err());
    }

    #[test]
    fn create_ap_builds_sized_network_info_and_node() {
        let mut request = vec![0u8; 0xbc + 5];
        request[0x74 + 0x12] = 4;
        request[0x74 + 0x14..0x74 + 0x16].copy_from_slice(&7u16.to_le_bytes());
        request[0xbc..].copy_from_slice(b"hello");
        let (info, session, _) = make_network_info(&request, false, &[0; 33], &[2, 1, 2, 3, 4, 5]).unwrap();
        assert_eq!(info.len(), NETWORK_INFO_SIZE);
        assert_eq!(&info[NETWORK_ID_SESSION..NETWORK_ID_SESSION + 16], &session);
        assert_eq!(info[LDN_NODE_COUNT], 1);
        assert_eq!(info[LDN_NODE_COUNT_MAX], 4);
        assert_eq!(u16::from_le_bytes(info[LDN_ADVERTISE_SIZE..LDN_ADVERTISE_SIZE + 2].try_into().unwrap()), 5);
    }

    #[test]
    fn private_ap_uses_security_parameter_session_id() {
        let mut request = vec![0u8; 0xdc];
        request[0x54..0x64].copy_from_slice(&[0x5a; 16]);
        request[0x94 + 0x12] = 3;
        let (info, session, _) = make_network_info(&request, true, &[0; 33], &[2, 1, 2, 3, 4, 5]).unwrap();
        assert_eq!(session, [0x5a; 16]);
        assert_eq!(&info[NETWORK_ID_SESSION..NETWORK_ID_SESSION + 16], &[0x5a; 16]);
    }
}
