//! IP-hosted ldn_mitm discovery/association plus Sword Pia v4 receive path.
//!
//! The LDN control plane is independent of NEX. TCP associations remain open for the lifetime
//! of a seat. Pia packets are authenticated and decoded after association; game RPCs are opaque.
use anyhow::{bail, Context};
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes128Gcm, Nonce, Tag};
use std::{collections::BTreeMap, net::{Ipv4Addr, SocketAddr}, sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream, UdpSocket}, sync::{mpsc, Mutex}};
use crate::pokemon_sword;

const MAGIC: u32 = 0x1145_1400;
const HEADER: usize = 12;
const PORT: u16 = 11452;
const PIA_PORT: u16 = 12345;
const SCAN: u8 = 0;
const SCAN_RESP: u8 = 1;
const CONNECT: u8 = 2;
const SYNC_NETWORK: u8 = 3;
const NETWORK_INFO_SIZE: usize = 0x480;
const NODE_INFO_SIZE: usize = 0x40;
const OFF_SESSION_ID: usize = 0x10;
const OFF_HOST_MAC: usize = 0x20;
const OFF_SSID: usize = 0x26;
const OFF_CHANNEL: usize = 0x48;
const OFF_SECURITY_MODE: usize = 0x60;
const OFF_ACCEPT_POLICY: usize = 0x62;
const OFF_NODE_COUNT_MAX: usize = 0x66;
const OFF_NODE_COUNT: usize = 0x67;
const OFF_NODES: usize = 0x68;
const OFF_ADVERTISE_SIZE: usize = 0x26a;
const OFF_ADVERTISE_DATA: usize = 0x26c;
const MAX_NODES: usize = 8;

#[derive(Clone)]
struct Seat { tx: mpsc::UnboundedSender<Vec<u8>>, index: usize }

struct State {
    info: Vec<u8>,
    seats: BTreeMap<u64, Seat>,
    next_id: u64,
    session_key: [u8; 16],
    network_id: u32,
}

fn compress_zeros(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] != 0 { out.push(data[i]); i += 1; continue; }
        let mut run = 0usize;
        while i + run < data.len() && data[i + run] == 0 && run < 256 { run += 1; }
        out.extend_from_slice(&[0, (run - 1) as u8]);
        i += run;
    }
    out
}

fn decompress_zeros(data: &[u8], expected: usize) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut i = 0;
    while i < data.len() {
        let b = data[i]; i += 1;
        if b != 0 { out.push(b); }
        else {
            let count = *data.get(i).context("truncated zero-run encoding")? as usize + 1;
            i += 1;
            if out.len().saturating_add(count) > expected { bail!("zero-run exceeds declared length"); }
            out.resize(out.len() + count, 0);
        }
        if out.len() > expected { bail!("decoded LDN payload exceeds declared length"); }
    }
    if out.len() != expected { bail!("decoded LDN payload length {}, expected {expected}", out.len()); }
    Ok(out)
}

fn frame(kind: u8, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let compressed = compress_zeros(payload);
    let (body, flag) = if !payload.is_empty() && compressed.len() < payload.len() { (compressed, 1u8) } else { (payload.to_vec(), 0u8) };
    if body.len() > u16::MAX as usize || payload.len() > u16::MAX as usize { bail!("LDN frame too large"); }
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.push(kind); out.push(flag);
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> anyhow::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; HEADER];
    reader.read_exact(&mut h).await.context("read LDN frame header")?;
    if u32::from_le_bytes(h[0..4].try_into()?) != MAGIC { bail!("invalid ldn_mitm magic"); }
    let kind = h[4]; let flags = h[5];
    let body_len = u16::from_le_bytes([h[6], h[7]]) as usize;
    let decoded_len = u16::from_le_bytes([h[8], h[9]]) as usize;
    if body_len > 0x5000 || decoded_len > 0x5000 { bail!("LDN frame length exceeds limit"); }
    let mut body = vec![0; body_len];
    reader.read_exact(&mut body).await.context("read LDN frame payload")?;
    let payload = if flags & 1 != 0 { decompress_zeros(&body, decoded_len)? } else {
        if body.len() != decoded_len { bail!("uncompressed LDN length mismatch"); }
        body
    };
    Ok((kind, payload))
}

fn node_mac(ip: Ipv4Addr) -> [u8; 6] {
    let mut m = [0u8; 6]; m[..2].copy_from_slice(&[2,0]); m[2..].copy_from_slice(&ip.octets()); m
}

fn node_info(ip: Ipv4Addr, mac: [u8;6], index: usize, name: &[u8], version: u16) -> [u8; NODE_INFO_SIZE] {
    let mut n = [0u8; NODE_INFO_SIZE];
    n[..4].copy_from_slice(&ip.octets().map(|b| b).into_iter().rev().collect::<Vec<_>>());
    n[4..10].copy_from_slice(&mac);
    n[0x0a] = index as u8; n[0x0b] = 1;
    let len = name.len().min(0x20); n[0x0c..0x0c+len].copy_from_slice(&name[..len]);
    n[0x2e..0x30].copy_from_slice(&version.to_le_bytes());
    n
}

fn build_sword_trade_advertisement() -> Vec<u8> {
    // Sword/Shield Link Trade's 0x180-byte application data (scene 60001, app version 7).
    // The profile/player block is deliberately blank; the retail UI normally supplies it.
    let mut a = vec![0u8; 0x180];
    let network_id = rand::random::<u32>();
    a[0..4].copy_from_slice(&network_id.to_le_bytes());
    a[8] = 5; a[9] = 0x18;
    a[12..16].copy_from_slice(&rand::random::<u32>().to_le_bytes());
    a[0x1a..0x1c].copy_from_slice(&0x0d70u16.to_le_bytes());
    a[0x1d] = 0; a[0x1e] = 1;
    let crc = crc16_arc(&a[0x1a..]);
    a[0x18..0x1a].copy_from_slice(&crc.to_le_bytes());
    a
}

fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xa001 } else { crc >> 1 }; }
    }
    crc
}

fn sead_bytes(seed: u32) -> [u8; 16] {
    let mut s = [0u32; 4];
    let mut t = seed;
    for i in 1..=4 {
        t ^= t >> 30;
        t = t.wrapping_mul(0x6c07_8965).wrapping_add(i);
        s[i-1] = t;
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        let s0 = s[0]; let s3 = s[3];
        let mut x = s0 ^ s0.wrapping_shl(11);
        x ^= x >> 8; x ^= s3; x ^= s3 >> 19;
        s = [s[1], s[2], s3, x];
        out[i*4..i*4+4].copy_from_slice(&x.to_le_bytes());
    }
    out
}

fn pia_session_key(seed: u32) -> [u8;16] {
    let cipher = Aes128::new_from_slice(pokemon_sword::PIA_GAME_KEY.as_bytes()).expect("16-byte key");
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&sead_bytes(seed));
    cipher.encrypt_block(&mut block);
    block.into()
}

fn pia_iv(network_id: u32, source_mac: [u8;6], nonce: [u8;8]) -> [u8;12] {
    let mut input = Vec::with_capacity(10);
    input.extend_from_slice(&network_id.to_le_bytes());
    input.extend_from_slice(&source_mac);
    let crc = crc32fast::hash(&input).to_be_bytes();
    let mut iv = [0u8;12];
    iv[..3].copy_from_slice(&crc[..3]);
    iv[3] = 0; // Sword retail source-id byte is zero.
    iv[4..].copy_from_slice(&nonce);
    iv
}

#[derive(Debug, Clone)]
struct PiaMessage { flags: u8, protocol: u8, port: u32, destination: u64, source: u64, payload: Vec<u8> }

fn decrypt_pia4(data: &[u8], key: &[u8;16], network_id: u32, source_mac: [u8;6]) -> anyhow::Result<Vec<u8>> {
    if data.len() < 0x20 || data[..4] != [0x32,0xab,0x98,0x64] || data[4] & 0x7f != 4 { bail!("not a Pia v4 datagram"); }
    if data[4] & 0x80 == 0 { return Ok(data[0x20..].to_vec()); }
    let nonce: [u8;8] = data[8..16].try_into()?;
    let iv = pia_iv(network_id, source_mac, nonce);
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid Pia key"))?;
    let mut body = data[0x20..].to_vec();
    let tag = Tag::from_slice(&data[16..32]);
    cipher.decrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut body, tag)
        .map_err(|_| anyhow::anyhow!("Pia v4 AES-GCM authentication failed"))?;
    Ok(body)
}

fn parse_pia_messages(plain: &[u8]) -> anyhow::Result<Vec<PiaMessage>> {
    let mut out = Vec::new(); let mut off = 0usize;
    let mut fields = [0u64;5]; // flags,size,proto+port,destination,source
    while off < plain.len() {
        let present = plain[off]; if present == 0xff { break; }
        if present == 0 && out.is_empty() { bail!("Pia inherited header has no predecessor"); }
        off += 1;
        let specs = [(1u8,1usize,0usize),(2,2,1),(4,4,2),(8,8,3),(16,8,4)];
        for (bit,width,index) in specs {
            if present & bit != 0 {
                if off + width > plain.len() { bail!("truncated Pia v4 message header"); }
                let mut v = 0u64; for b in &plain[off..off+width] { v = (v<<8) | *b as u64; }
                fields[index] = v; off += width;
            } else if out.is_empty() { fields[index] = 0; }
        }
        let size = fields[1] as usize;
        if size > plain.len().saturating_sub(off) { bail!("Pia message payload exceeds datagram"); }
        let pp = fields[2] as u32;
        out.push(PiaMessage { flags: fields[0] as u8, protocol: (pp >> 24) as u8, port: pp & 0x00ff_ffff,
            destination: fields[3], source: fields[4], payload: plain[off..off+size].to_vec() });
        off += size;
        off = (off + 3) & !3;
    }
    Ok(out)
}

fn build_network_info(host_ip: Ipv4Addr, host_mac: [u8;6], session_id: [u8;16],
                      advertise: &[u8], scene: u16, app_version: u16) -> anyhow::Result<Vec<u8>> {
    if advertise.len() > 0x180 { bail!("Sword advertisement exceeds 0x180 bytes"); }
    let mut n = vec![0u8; NETWORK_INFO_SIZE];
    n[0..8].copy_from_slice(&u64::from_str_radix(pokemon_sword::TITLE_ID,16)?.to_le_bytes());
    n[8..10].copy_from_slice(&0u16.to_le_bytes());
    n[10..12].copy_from_slice(&scene.to_le_bytes());
    n[12..16].copy_from_slice(&(app_version as u32).to_le_bytes());
    n[OFF_SESSION_ID..OFF_SESSION_ID+16].copy_from_slice(&session_id);
    n[OFF_HOST_MAC..OFF_HOST_MAC+6].copy_from_slice(&host_mac);
    let ssid = hex::encode(session_id);
    n[OFF_SSID] = ssid.len() as u8;
    n[OFF_SSID+1..OFF_SSID+1+ssid.len()].copy_from_slice(ssid.as_bytes());
    n[OFF_CHANNEL..OFF_CHANNEL+2].copy_from_slice(&1i16.to_le_bytes());
    n[0x4a] = 3; n[0x4b] = 2; // link level and LDN network type
    n[OFF_SECURITY_MODE..OFF_SECURITY_MODE+2].copy_from_slice(&1u16.to_le_bytes());
    n[OFF_ACCEPT_POLICY] = 0;
    n[OFF_NODE_COUNT_MAX] = 4; n[OFF_NODE_COUNT] = 1;
    let host = node_info(host_ip, host_mac, 0, b"Rustendo", app_version);
    n[OFF_NODES..OFF_NODES+NODE_INFO_SIZE].copy_from_slice(&host);
    for i in 1..MAX_NODES { n[OFF_NODES+i*NODE_INFO_SIZE+0x0a] = i as u8; }
    n[OFF_ADVERTISE_SIZE..OFF_ADVERTISE_SIZE+2].copy_from_slice(&(advertise.len() as u16).to_le_bytes());
    n[OFF_ADVERTISE_DATA..OFF_ADVERTISE_DATA+advertise.len()].copy_from_slice(advertise);
    Ok(n)
}

fn set_node(info: &mut [u8], index: usize, node: &[u8;NODE_INFO_SIZE]) {
    let at = OFF_NODES + index * NODE_INFO_SIZE;
    info[at..at+NODE_INFO_SIZE].copy_from_slice(node);
    info[OFF_NODE_COUNT] = info[OFF_NODE_COUNT].max((index+1) as u8);
}

fn make_node_from_connect(payload: &[u8], index: usize, fallback_ip: Ipv4Addr) -> anyhow::Result<[u8;NODE_INFO_SIZE]> {
    if payload.len() < NODE_INFO_SIZE { bail!("Connect payload must contain 0x40-byte NodeInfo"); }
    let mut node: [u8;NODE_INFO_SIZE] = payload[..NODE_INFO_SIZE].try_into()?;
    let ip = Ipv4Addr::new(node[3],node[2],node[1],node[0]);
    let ip = if ip.is_unspecified() { fallback_ip } else { ip };
    node[..4].copy_from_slice(&ip.octets().into_iter().rev().collect::<Vec<_>>());
    node[0x0a] = index as u8; node[0x0b] = 1;
    Ok(node)
}

async fn send_sync(tx: &mpsc::UnboundedSender<Vec<u8>>, info: &[u8]) -> anyhow::Result<()> {
    tx.send(frame(SYNC_NETWORK, info)?).map_err(|_| anyhow::anyhow!("peer writer closed"))
}

async fn tcp_peer(mut stream: TcpStream, peer: SocketAddr, state: Arc<Mutex<State>>) -> anyhow::Result<()> {
    let (kind, payload) = read_frame(&mut stream).await?;
    if kind != CONNECT { bail!("expected Connect (2), got {kind}"); }
    let index = {
        let s = state.lock().await;
        (1..(s.info[OFF_NODE_COUNT_MAX] as usize).min(MAX_NODES)).find(|i| {
            let at = OFF_NODES + i*NODE_INFO_SIZE;
            s.info[at+0x0b] == 0
        }).ok_or_else(|| anyhow::anyhow!("LDN network is full"))?
    };
    let peer_ip = match peer.ip() { std::net::IpAddr::V4(v) => v, _ => bail!("IPv6 peers are not supported by this LDN host") };
    let node = make_node_from_connect(&payload, index, peer_ip)?;
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (mut rd, mut wr) = stream.into_split();
    let writer = tokio::spawn(async move { while let Some(bytes) = rx.recv().await { if wr.write_all(&bytes).await.is_err() { break; } } });
    let id = {
        let mut s = state.lock().await;
        set_node(&mut s.info, index, &node);
        s.next_id += 1; let id = s.next_id;
        s.seats.insert(id, Seat { tx: tx.clone(), index });
        let sync = frame(SYNC_NETWORK, &s.info)?;
        for seat in s.seats.values() { let _ = seat.tx.send(sync.clone()); }
        id
    };
    tracing::info!(%peer, index, "LDN station associated; SyncNetwork sent");
    let mut discard = [0u8;1024];
    loop {
        match rd.read(&mut discard).await {
            Ok(0) => break,
            Ok(_) => { /* the TCP association is held open; no further control messages are defined here */ }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => break,
        }
    }
    {
        let mut s = state.lock().await;
        if let Some(seat) = s.seats.remove(&id) {
            let at = OFF_NODES + seat.index*NODE_INFO_SIZE;
            s.info[at..at+NODE_INFO_SIZE].fill(0);
            s.info[at+0x0a] = seat.index as u8;
            s.info[OFF_NODE_COUNT] = (1..MAX_NODES).filter(|i| s.info[OFF_NODES+i*NODE_INFO_SIZE+0x0b] != 0).max().unwrap_or(0) as u8 + 1;
            let sync = frame(SYNC_NETWORK, &s.info)?;
            for seat in s.seats.values() { let _ = seat.tx.send(sync.clone()); }
        }
    }
    writer.abort();
    tracing::info!(%peer, index, "LDN station disconnected");
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let host_ip: Ipv4Addr = std::env::var("LDN_HOST_IP").context("set LDN_HOST_IP to the LAN IPv4 address advertised to Switch clients")?.parse()?;
    let host_mac = node_mac(host_ip);
    let scene: u16 = std::env::var("LDN_SCENE_ID").unwrap_or_else(|_| "60001".into()).parse()?;
    let app_version: u16 = std::env::var("LDN_APP_VERSION").unwrap_or_else(|_| "7".into()).parse()?;
    let session_id: [u8;16] = rand::random();
    let advertise = match std::env::var("LDN_APP_DATA_HEX") {
        Ok(s) => hex::decode(s.trim())?,
        Err(_) => build_sword_trade_advertisement(),
    };
    let network_id = u32::from_le_bytes(advertise.get(0..4).context("Sword advertisement missing network id")?.try_into()?);
    let seed = u32::from_le_bytes(advertise.get(12..16).context("Sword advertisement missing session seed")?.try_into()?);
    let key = pia_session_key(seed);
    let info = build_network_info(host_ip, host_mac, session_id, &advertise, scene, app_version)?;
    let state = Arc::new(Mutex::new(State { info, seats: BTreeMap::new(), next_id: 0, session_key: key, network_id }));
    let bind = std::env::var("LDN_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let udp = UdpSocket::bind((bind.as_str(), PORT)).await.context("bind LDN UDP discovery :11452")?;
    let tcp = TcpListener::bind((bind.as_str(), PORT)).await.context("bind LDN TCP association :11452")?;
    let pia = UdpSocket::bind((bind.as_str(), PIA_PORT)).await.context("bind Pia UDP :12345")?;
    tracing::info!(%host_ip, scene, app_version, "Sword LDN/Pia host listening on UDP+TCP :11452 and UDP :12345");
    let s1 = state.clone();
    tokio::spawn(async move {
        let mut buf = [0u8;4096];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else { continue; };
            if n < HEADER || u32::from_le_bytes(buf[0..4].try_into().unwrap()) != MAGIC || buf[4] != SCAN { continue; }
            let info = s1.lock().await.info.clone();
            if let Ok(reply) = frame(SCAN_RESP, &info) { let _ = udp.send_to(&reply, peer).await; }
        }
    });
    let s2 = state.clone();
    tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((stream, peer)) => { let s=s2.clone(); tokio::spawn(async move { if let Err(e)=tcp_peer(stream,peer,s).await { tracing::debug!(%peer,error=%e,"LDN TCP association ended"); } }); }
                Err(e) => tracing::warn!(error=%e,"LDN TCP accept failed"),
            }
        }
    });
    let mut packet = [0u8;65535];
    loop {
        let (n, peer) = pia.recv_from(&mut packet).await?;
        let peer_ip = match peer.ip() { std::net::IpAddr::V4(v) => v, _ => continue };
        let (key, network_id) = { let s=state.lock().await; (s.session_key,s.network_id) };
        match decrypt_pia4(&packet[..n], &key, network_id, node_mac(peer_ip)) {
            Ok(plain) => match parse_pia_messages(&plain) {
                Ok(messages) => for m in messages {
                    tracing::debug!(%peer, protocol=m.protocol, port=m.port, destination=m.destination, source=m.source, flags=m.flags, bytes=m.payload.len(), "Pia v4 message decoded");
                },
                Err(e) => tracing::debug!(%peer,error=%e,"Pia v4 message parse rejected"),
            },
            Err(e) => tracing::trace!(%peer,error=%e,"Pia datagram ignored"),
        }
    }
}
