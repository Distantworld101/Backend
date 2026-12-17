//! Ryubing/RyuLDN TCP matchmaking protocol (separate from Switch ldn_mitm/Pia).
//!
//! Implements the RLDN v1 framing and the basic public-room lifecycle. This first
//! server intentionally supports direct-IP sessions only; it does not implement
//! the RyuLDN P2P proxy/NAT traversal packet family.
use anyhow::{bail, Context};
use std::{collections::BTreeMap, net::{IpAddr, Ipv4Addr, SocketAddr}, sync::Arc};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::{mpsc, Mutex}};

const MAGIC: u32 = u32::from_le_bytes(*b"RLDN");
const VERSION: u8 = 1;
const HEADER: usize = 10;
const MAX_PACKET: usize = 131_072;
const INITIALIZE: u8 = 0;
const CREATE_AP: u8 = 2;
const SYNC_NETWORK: u8 = 7;
const SCAN: u8 = 10;
const SCAN_REPLY: u8 = 11;
const SCAN_REPLY_END: u8 = 12;
const CONNECT: u8 = 13;
const CONNECTED: u8 = 16;
const DISCONNECT: u8 = 17;
const SET_ACCEPT_POLICY: u8 = 22;
const SET_ADVERTISE_DATA: u8 = 23;
const PING: u8 = 254;
const NETWORK_ERROR: u8 = 255;
const ERR_TOO_MANY: i32 = 2;
const ERR_VERSION_LOW: i32 = 3;
const ERR_VERSION_HIGH: i32 = 4;
const ERR_CONNECT_FAILURE: i32 = 5;
const ERR_NOT_FOUND: i32 = 6;
const ERR_UNKNOWN: i32 = -1;
const NETWORK_INFO: usize = 0x480;
const NODE_SIZE: usize = 0x40;
const NODE_BASE: usize = 0x68;
const MAX_NODES: usize = 8;

#[derive(Clone)]
struct Peer { tx: mpsc::UnboundedSender<Vec<u8>>, node: usize }

struct Room { info: Vec<u8>, players: BTreeMap<u64, Peer>, max: usize, passphrase: String }

#[derive(Default)]
struct State { rooms: BTreeMap<[u8; 16], Room>, next_peer: u64 }

fn packet(kind: u8, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    if data.len() > MAX_PACKET - HEADER { bail!("RyuLDN packet too large"); }
    let mut out = Vec::with_capacity(HEADER + data.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(kind); out.push(VERSION);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

async fn read_packet<R: AsyncRead + Unpin>(stream: &mut R) -> anyhow::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; HEADER];
    stream.read_exact(&mut h).await.context("read RyuLDN header")?;
    if u32::from_le_bytes(h[0..4].try_into()?) != MAGIC { bail!("invalid RyuLDN magic"); }
    if h[5] != VERSION { bail!("unsupported RyuLDN version {}", h[5]); }
    let size = u32::from_le_bytes(h[6..10].try_into()?) as usize;
    if size > MAX_PACKET - HEADER { bail!("RyuLDN packet exceeds limit"); }
    let mut data = vec![0; size];
    stream.read_exact(&mut data).await.context("read RyuLDN payload")?;
    Ok((h[4], data))
}

fn send(tx: &mpsc::UnboundedSender<Vec<u8>>, kind: u8, data: &[u8]) {
    if let Ok(frame) = packet(kind, data) { let _ = tx.send(frame); }
}
fn error(tx: &mpsc::UnboundedSender<Vec<u8>>, code: i32) { send(tx, NETWORK_ERROR, &code.to_le_bytes()); }

fn new_mac(seed: u64) -> [u8; 6] {
    let b = seed.to_le_bytes();
    [0x02, b[0], b[1], b[2], b[3], b[4]]
}
fn new_id(seed: u64, peer: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&seed.to_le_bytes());
    id[8..].copy_from_slice(&peer.to_le_bytes());
    id
}
fn hex_id(id: &[u8;16]) -> String { id.iter().map(|b| format!("{b:02x}")).collect() }

fn make_node(ip: Ipv4Addr, mac: [u8;6], node: usize, name: &[u8], version: u16) -> [u8; NODE_SIZE] {
    let mut out = [0u8; NODE_SIZE];
    out[..4].copy_from_slice(&u32::from(ip).to_le_bytes());
    out[4..10].copy_from_slice(&mac);
    out[10] = node as u8; out[11] = 1;
    let n = name.len().min(33);
    out[12..12+n].copy_from_slice(&name[..n]);
    out[46..48].copy_from_slice(&version.to_le_bytes());
    out
}
fn refresh_count(info: &mut [u8]) {
    let mut count = 0u8;
    for i in 0..MAX_NODES {
        if info[NODE_BASE + i*NODE_SIZE + 11] != 0 { count += 1; }
    }
    info[0x67] = count;
}
fn room_snapshot(info: &[u8]) -> Vec<u8> { info.to_vec() }

fn leave_room(state: &mut State, sid: [u8;16], peer_id: u64, node: usize) {
    if node == 0 {
        if let Some(room) = state.rooms.remove(&sid) {
            for peer in room.players.values() { error(&peer.tx, ERR_NOT_FOUND); }
        }
        return;
    }
    let mut remove = false;
    if let Some(room) = state.rooms.get_mut(&sid) {
        room.players.remove(&peer_id);
        let at = NODE_BASE + node*NODE_SIZE;
        room.info[at+11] = 0;
        room.info[at+4..at+10].fill(0);
        refresh_count(&mut room.info);
        let info = room.info.clone();
        for peer in room.players.values() { send(&peer.tx, SYNC_NETWORK, &info); }
        remove = room.players.is_empty();
    }
    if remove { state.rooms.remove(&sid); }
}

async fn client(mut socket: TcpStream, peer_addr: SocketAddr, state: Arc<Mutex<State>>) -> anyhow::Result<()> {
    let (mut reader, mut writer) = socket.into_split();
    let (incoming_tx, mut incoming_rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();
    tokio::spawn(async move {
        loop {
            match read_packet(&mut reader).await {
                Ok(packet) => if incoming_tx.send(packet).is_err() { break; },
                Err(_) => break,
            }
        }
    });
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut peer_id = 0u64;
    let mut my_room: Option<[u8;16]> = None;
    let mut initialized = false;
    let mut passphrase = String::new();
    let mut my_mac = [0u8;6];
    let mut my_node = 0usize;

    loop {
        tokio::select! {
            incoming = incoming_rx.recv() => {
                let (kind, data) = match incoming { Some(packet) => packet, None => break };
                match kind {
                    INITIALIZE => {
                        if data.len() < 22 { bail!("short RyuLDN Initialize"); }
                        if !initialized {
                            let mut s = state.lock().await;
                            s.next_peer += 1;
                            peer_id = s.next_peer;
                            let id = new_id(crate::util::random_u64(), peer_id);
                            my_mac = new_mac(crate::util::random_u64());
                            let mut response = Vec::with_capacity(22);
                            response.extend_from_slice(&id);
                            response.extend_from_slice(&my_mac);
                            send(&tx, INITIALIZE, &response);
                            initialized = true;
                        }
                    }
                    1 => {
                        passphrase = String::from_utf8_lossy(&data).trim_end_matches('\0').to_owned();
                    }
                    CREATE_AP => {
                        if !initialized || data.len() < 0xBC || my_room.is_some() {
                            error(&tx, ERR_UNKNOWN); continue;
                        }
                        let mut sid = [0u8;16];
                        sid.copy_from_slice(&new_id(crate::util::random_u64(), peer_id));
                        let scene = u16::from_le_bytes([data[0x7e], data[0x7f]]);
                        let comm_id = u64::from_le_bytes(data[0x74..0x7c].try_into()?);
                        let channel = u16::from_le_bytes([data[0x84], data[0x85]]);
                        let max_nodes = (data[0x86] as usize).clamp(2,8);
                        let version = u16::from_le_bytes([data[0x88], data[0x89]]);
                        let name = &data[0x44..0x44+33];
                        let adv = &data[0xBC..];
                        if adv.len() > 384 { error(&tx, ERR_UNKNOWN); continue; }
                        let ip = match peer_addr.ip() { IpAddr::V4(v) => v, IpAddr::V6(v) => v.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED) };
                        let mut info = vec![0u8; NETWORK_INFO];
                        info[0..8].copy_from_slice(&comm_id.to_le_bytes());
                        info[10..12].copy_from_slice(&scene.to_le_bytes());
                        info[16..32].copy_from_slice(&sid);
                        info[32..38].copy_from_slice(&my_mac);
                        info[38] = 32;
                        info[39..71].copy_from_slice(hex_id(&sid).as_bytes());
                        info[72..74].copy_from_slice(&channel.to_le_bytes());
                        info[74] = 3; info[75] = 2;
                        info[0x60..0x62].copy_from_slice(&u16::from_le_bytes([data[0],data[1]]).to_le_bytes());
                        info[0x66] = max_nodes as u8;
                        let node = make_node(ip, my_mac, 0, name, version);
                        info[NODE_BASE..NODE_BASE+NODE_SIZE].copy_from_slice(&node);
                        let adv_len = adv.len();
                        info[0x26a..0x26c].copy_from_slice(&(adv_len as u16).to_le_bytes());
                        info[0x26c..0x26c+adv_len].copy_from_slice(adv);
                        refresh_count(&mut info);
                        let mut players = BTreeMap::new();
                        players.insert(peer_id, Peer { tx: tx.clone(), node: 0 });
                        state.lock().await.rooms.insert(sid, Room { info: info.clone(), players, max: max_nodes, passphrase: passphrase.clone() });
                        my_room = Some(sid); my_node = 0;
                        send(&tx, CONNECTED, &info);
                    }
                    SCAN => {
                        if data.len() < 0x60 { error(&tx, ERR_UNKNOWN); continue; }
                        let wanted_comm = u64::from_le_bytes(data[0..8].try_into()?);
                        let wanted_scene = u16::from_le_bytes([data[10], data[11]]);
                        let rooms = state.lock().await;
                        for room in rooms.rooms.values() {
                            let comm = u64::from_le_bytes(room.info[0..8].try_into()?);
                            let scene = u16::from_le_bytes([room.info[10], room.info[11]]);
                            let matches = (wanted_comm == 0 || wanted_comm == comm)
                                && (wanted_scene == 0 || wanted_scene == scene);
                            let pass_required = !room.passphrase.is_empty();
                            if matches && (!pass_required || room.passphrase == passphrase) {
                                send(&tx, SCAN_REPLY, &room_snapshot(&room.info));
                            }
                        }
                        send(&tx, SCAN_REPLY_END, &[]);
                    }
                    CONNECT => {
                        if !initialized { error(&tx, ERR_CONNECT_FAILURE); continue; }
                        if data.len() < 0x4FC || my_room.is_some() { error(&tx, ERR_NOT_FOUND); continue; }
                        let network_info = &data[0x7c..0x7c+NETWORK_INFO];
                        let mut sid = [0u8;16]; sid.copy_from_slice(&network_info[16..32]);
                        let version = u32::from_le_bytes(data[0x74..0x78].try_into()?) as u16;
                        let name = &data[0x44..0x44+33];
                        let ip = match peer_addr.ip() { IpAddr::V4(v) => v, IpAddr::V6(v) => v.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED) };
                        let mut s = state.lock().await;
                        if let Some(room) = s.rooms.get_mut(&sid) {
                            let host_version = u16::from_le_bytes([room.info[NODE_BASE+46],room.info[NODE_BASE+47]]);
                            if version < host_version { error(&tx, ERR_VERSION_LOW); continue; }
                            if version > host_version { error(&tx, ERR_VERSION_HIGH); continue; }
                            let node = (1..room.max).find(|i| room.info[NODE_BASE+i*NODE_SIZE+11] == 0);
                            if let Some(index) = node {
                                let mac = new_mac(crate::util::random_u64());
                                let entry = make_node(ip, mac, index, name, version);
                                room.info[NODE_BASE+index*NODE_SIZE..NODE_BASE+(index+1)*NODE_SIZE].copy_from_slice(&entry);
                                refresh_count(&mut room.info);
                                room.players.insert(peer_id, Peer { tx: tx.clone(), node: index });
                                let info = room.info.clone();
                                for p in room.players.values() { send(&p.tx, SYNC_NETWORK, &info); }
                                send(&tx, CONNECTED, &info);
                                my_room = Some(sid); my_node = index; my_mac = mac;
                            } else { error(&tx, ERR_TOO_MANY); }
                        } else { error(&tx, ERR_NOT_FOUND); }
                    }
                    SET_ACCEPT_POLICY => {
                        if data.is_empty() { error(&tx, ERR_UNKNOWN); continue; }
                        if let Some(sid) = my_room {
                            let mut s = state.lock().await;
                            if let Some(room) = s.rooms.get_mut(&sid) {
                                room.info[0x62] = data[0];
                                let info = room.info.clone();
                                for p in room.players.values() { send(&p.tx, SYNC_NETWORK, &info); }
                            }
                        }
                    }
                    SET_ADVERTISE_DATA => {
                        if data.len() > 384 { error(&tx, ERR_UNKNOWN); continue; }
                        if let Some(sid) = my_room {
                            let mut s = state.lock().await;
                            if let Some(room) = s.rooms.get_mut(&sid) {
                                room.info[0x26a..0x26c].copy_from_slice(&(data.len() as u16).to_le_bytes());
                                room.info[0x26c..0x26c+384].fill(0);
                                room.info[0x26c..0x26c+data.len()].copy_from_slice(&data);
                                let info = room.info.clone();
                                for p in room.players.values() { send(&p.tx, SYNC_NETWORK, &info); }
                            }
                        }
                    }
                    DISCONNECT => {
                        if let Some(sid) = my_room.take() {
                            leave_room(&mut state.lock().await, sid, peer_id, my_node);
                        }
                    }
                    PING => { if data.len() >= 2 { send(&tx, PING, &data[..2]); } }
                    _ => {}
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Some(bytes) => { writer.write_all(&bytes).await.context("write RyuLDN packet")?; }
                    None => break,
                }
            }
        }
    }

    if let Some(sid) = my_room {
        leave_room(&mut state.lock().await, sid, peer_id, my_node);
    }
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let bind = std::env::var("RYULDN_BIND").unwrap_or_else(|_| "0.0.0.0:24872".into());
    let listener = TcpListener::bind(&bind).await.context("bind RyuLDN TCP listener")?;
    let state = Arc::new(Mutex::new(State::default()));
    tracing::info!(%bind, "Ryubing RyuLDN matchmaking server listening");
    loop {
        let (socket, addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = client(socket, addr, state).await {
                tracing::debug!(%addr, error = %e, "RyuLDN client disconnected");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ryu_header_is_little_endian_rldn() {
        let frame = packet(INITIALIZE, &[1,2,3]).unwrap();
        assert_eq!(&frame[..4], b"RLDN");
        assert_eq!(frame[4], INITIALIZE);
        assert_eq!(frame[5], VERSION);
        assert_eq!(u32::from_le_bytes(frame[6..10].try_into().unwrap()), 3);
    }
    #[test]
    fn node_layout_uses_0x40_bytes() {
        let n = make_node(Ipv4Addr::new(10,0,0,2), [2,1,2,3,4,5], 1, b"tester", 7);
        assert_eq!(n[11], 1);
        assert_eq!(&n[12..18], b"tester");
        assert_eq!(u16::from_le_bytes([n[46],n[47]]), 7);
    }
}
