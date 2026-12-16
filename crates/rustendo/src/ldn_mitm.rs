//! IP-hosted ldn_mitm discovery/association plus Sword Pia v4 station and mesh bootstrap.
//!
//! The LDN control plane is independent of NEX. TCP associations remain open for the lifetime
//! of a seat. Pia reliable windows and game-mode RPC handlers remain follow-up work.
use anyhow::{bail, Context};
use std::{collections::BTreeMap, net::{Ipv4Addr, SocketAddr}, sync::Arc};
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
    let (body, flag) = if !payload.is_empty() { (compressed, 1u8) } else { (payload.to_vec(), 0u8) };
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
    let octets = ip.octets();
    n[..4].copy_from_slice(&[octets[3], octets[2], octets[1], octets[0]]);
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
    let network_id = crate::util::random_u64() as u32;
    a[0..4].copy_from_slice(&network_id.to_le_bytes());
    a[8] = 5; a[9] = 0x18;
    a[12..16].copy_from_slice(&(crate::util::random_u64() as u32).to_le_bytes());
    a[0x1a..0x1c].copy_from_slice(&0x0d70u16.to_le_bytes());
    a[0x1d] = 0; a[0x1e] = 1;
    let crc = crc16_arc(&a[0x1a..]);
    a[0x18..0x1a].copy_from_slice(&crc.to_le_bytes());
    a
}

fn encode_hex(data: &[u8]) -> String { data.iter().map(|b| format!("{b:02x}")).collect() }
fn decode_hex(s: &str) -> anyhow::Result<Vec<u8>> {
    if s.len()%2!=0 { bail!("hex input must have even length"); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).map_err(Into::into)).collect()
}

fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xa001 } else { crc >> 1 }; }
    }
    crc
}

fn build_network_info(host_ip: Ipv4Addr, host_mac: [u8;6], session_id: [u8;16],
                      advertise: &[u8], scene: u16, app_version: u16, host_name: &[u8]) -> anyhow::Result<Vec<u8>> {
    if advertise.len() > 0x180 { bail!("Sword advertisement exceeds 0x180 bytes"); }
    let mut n = vec![0u8; NETWORK_INFO_SIZE];
    n[0..8].copy_from_slice(&u64::from_str_radix(pokemon_sword::TITLE_ID,16)?.to_le_bytes());
    n[8..10].copy_from_slice(&0u16.to_le_bytes());
    n[10..12].copy_from_slice(&scene.to_le_bytes());
    n[12..16].copy_from_slice(&(app_version as u32).to_le_bytes());
    n[OFF_SESSION_ID..OFF_SESSION_ID+16].copy_from_slice(&session_id);
    n[OFF_HOST_MAC..OFF_HOST_MAC+6].copy_from_slice(&host_mac);
    let ssid = encode_hex(&session_id);
    n[OFF_SSID] = ssid.len() as u8;
    n[OFF_SSID+1..OFF_SSID+1+ssid.len()].copy_from_slice(ssid.as_bytes());
    n[OFF_CHANNEL..OFF_CHANNEL+2].copy_from_slice(&1i16.to_le_bytes());
    n[0x4a] = 3; n[0x4b] = 2; // link level and LDN network type
    n[OFF_SECURITY_MODE..OFF_SECURITY_MODE+2].copy_from_slice(&1u16.to_le_bytes());
    n[OFF_ACCEPT_POLICY] = 0;
    // The backend is a virtual LDN node, not a game participant. Reserve one node
    // for it and allow the normal player count to join by default.
    let default_max=match std::env::var("LDN_MODE").as_deref().unwrap_or("link-trade") {
        "max-raid" | "dynamax-adventure" | "link-battle" => 5,
        _ => 3,
    };
    let max_nodes: u8 = std::env::var("LDN_MAX_PARTICIPANTS").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(default_max).clamp(2,8);
    n[OFF_NODE_COUNT_MAX] = max_nodes; n[OFF_NODE_COUNT] = 1;
    let host = node_info(host_ip, host_mac, 0, host_name, app_version);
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

fn make_node_from_connect(payload: &[u8], index: usize, fallback_ip: Ipv4Addr, relay_ip: Option<Ipv4Addr>) -> anyhow::Result<[u8;NODE_INFO_SIZE]> {
    if payload.len() < NODE_INFO_SIZE { bail!("Connect payload must contain 0x40-byte NodeInfo"); }
    let mut node: [u8;NODE_INFO_SIZE] = payload[..NODE_INFO_SIZE].try_into()?;
    let ip = Ipv4Addr::new(node[3],node[2],node[1],node[0]);
    let ip = relay_ip.unwrap_or_else(|| if ip.is_unspecified() { fallback_ip } else { ip });
    node[..4].copy_from_slice(&ip.octets().into_iter().rev().collect::<Vec<_>>());
    node[0x0a] = index as u8; node[0x0b] = 1;
    Ok(node)
}

async fn tcp_peer(mut stream: TcpStream, peer: SocketAddr, state: Arc<Mutex<State>>, pia_host: Arc<Mutex<crate::pia4_host::Pia4Host>>, host_ip: Ipv4Addr, relay_mode: bool) -> anyhow::Result<()> {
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
    let node = make_node_from_connect(&payload, index, peer_ip, if relay_mode {Some(host_ip)} else {None})?;
    let node_ip = Ipv4Addr::new(node[3],node[2],node[1],node[0]);
    let node_mac: [u8;6] = node[4..10].try_into()?;
    pia_host.lock().await.seat(peer_ip,node_ip,node_mac,index as u8)?;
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
    pia_host.lock().await.unseat(peer_ip);
    writer.abort();
    tracing::info!(%peer, index, "LDN station disconnected");
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let host_ip: Ipv4Addr = std::env::var("LDN_HOST_IP").context("set LDN_HOST_IP to the LAN IPv4 address advertised to Switch clients")?.parse()?;
    let host_mac = node_mac(host_ip);
    let relay_mode = std::env::var("LDN_PIA_RELAY").map(|v| matches!(v.as_str(),"1"|"true"|"yes")).unwrap_or(false);
    let mode = std::env::var("LDN_MODE").unwrap_or_else(|_| "link-trade".into());
    let default_scene = match mode.as_str() {
        "link-trade" => Some(crate::pokemon_sword_modes::LINK_TRADE_LDN_SCENE),
        "max-raid" => Some(crate::pokemon_sword_modes::MAX_RAID_LDN_SCENE),
        "dynamax-adventure" => Some(crate::pokemon_sword_modes::DYNAMAX_ADVENTURE_LDN_SCENE),
        "link-battle" => None, // No verified Sword 1.3.2 local scene id is published here.
        _ => bail!("LDN_MODE must be link-trade, link-battle, max-raid, or dynamax-adventure"),
    };
    let configured_scene: Option<u16> = std::env::var("LDN_SCENE_ID").ok()
        .map(|v| v.parse()).transpose()?;
    let scene=configured_scene.or(default_scene)
        .context("link-battle requires an explicit, capture-verified LDN_SCENE_ID")?;
    let host_name = std::env::var("LDN_HOST_NAME").unwrap_or_else(|_| "Rustendo".into());
    let host_name = host_name.as_bytes();
    let app_version: u16 = std::env::var("LDN_APP_VERSION").unwrap_or_else(|_| "7".into()).parse()?;
    let mut session_id = [0u8;16];
    session_id[..8].copy_from_slice(&crate::util::random_u64().to_le_bytes());
    session_id[8..].copy_from_slice(&crate::util::random_u64().to_le_bytes());
    let advertise = match std::env::var("LDN_APP_DATA_HEX") {
        Ok(s) => decode_hex(s.trim())?,
        Err(_) => build_sword_trade_advertisement(),
    };
    let network_id = u32::from_le_bytes(advertise.get(0..4).context("Sword advertisement missing network id")?.try_into()?);
    let seed = u32::from_le_bytes(advertise.get(12..16).context("Sword advertisement missing session seed")?.try_into()?);
    let key = crate::pia4::session_key(pokemon_sword::PIA_GAME_KEY.as_bytes().try_into().expect("16-byte game key"), seed);
    let info = build_network_info(host_ip, host_mac, session_id, &advertise, scene, app_version, host_name)?;
    let state = Arc::new(Mutex::new(State { info, seats: BTreeMap::new(), next_id: 0 }));
    let bind = std::env::var("LDN_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let udp = UdpSocket::bind((bind.as_str(), PORT)).await.context("bind LDN UDP discovery :11452")?;
    let tcp = TcpListener::bind((bind.as_str(), PORT)).await.context("bind LDN TCP association :11452")?;
    let pia = UdpSocket::bind((bind.as_str(), PIA_PORT)).await.context("bind Pia UDP :12345")?;
    let pia_host = Arc::new(Mutex::new(crate::pia4_host::Pia4Host::new(network_id,key,host_ip,host_mac,relay_mode)));
    // Presence is opt-in because this process needs an authenticated account-service identity.
    // It is deliberately title-scoped and does not read or modify NEX_TITLE_ID.
    let presence_pid = std::env::var("LDN_HOST_PLAYER_ID").ok()
        .map(|v| v.parse::<u64>()).transpose()?;
    let presence = crate::presence::start_for_title(pokemon_sword::TITLE_ID, |_, _| {})?;
    if let (Some(pid), Some(reporter)) = (presence_pid, presence.as_ref()) {
        reporter.set(pid, true);
        tracing::info!(pid, "Sword host presence enabled");
    } else if presence_pid.is_none() {
        tracing::info!("Sword presence disabled; set LDN_HOST_PLAYER_ID to report the host account");
    }
    struct PresenceGuard(Option<(crate::presence::Presence, u64)>);
    impl Drop for PresenceGuard {
        fn drop(&mut self) {
            if let Some((reporter, pid)) = self.0.take() { reporter.set(pid, false); }
        }
    }
    let _presence_guard = PresenceGuard(presence_pid.zip(presence.clone()).map(|(pid, reporter)| (reporter, pid)));
    tracing::info!(%host_ip, scene, app_version, relay_mode, "Sword LDN/Pia host listening on UDP+TCP :11452 and UDP :12345");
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
    let pia_host_accept = pia_host.clone();
    tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((stream, peer)) => { let s=s2.clone(); let p=pia_host_accept.clone(); tokio::spawn(async move { if let Err(e)=tcp_peer(stream,peer,s,p,host_ip,relay_mode).await { tracing::debug!(%peer,error=%e,"LDN TCP association ended"); } }); }
                Err(e) => tracing::warn!(error=%e,"LDN TCP accept failed"),
            }
        }
    });
    let mut packet = [0u8;65535];
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    loop {
        tokio::select! {
            got = pia.recv_from(&mut packet) => {
                let (n, peer)=got?;
                let peer_ip=match peer.ip() { std::net::IpAddr::V4(v)=>v, _=>continue };
                if let Err(e)=pia_host.lock().await.on_datagram(&pia,&packet[..n],peer).await {
                    tracing::debug!(%peer,error=%e,"Pia v4 station handler rejected message");
                }
            }
            _ = tick.tick() => {
                if let Err(e)=pia_host.lock().await.tick(&pia).await {
                    tracing::warn!(error=%e,"Pia v4 periodic update failed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ldn_zero_run_codec_roundtrips_network_info() {
        let raw=vec![0u8;NETWORK_INFO_SIZE];
        let encoded=compress_zeros(&raw);
        assert!(encoded.len()<raw.len());
        assert_eq!(decompress_zeros(&encoded,NETWORK_INFO_SIZE).unwrap(),raw);
        assert!(decompress_zeros(&[0],2).is_err());
    }
    #[test]
    fn scan_response_frame_has_exact_lengths_and_magic() {
        let raw=vec![0u8;NETWORK_INFO_SIZE];
        let packet=frame(SCAN_RESP,&raw).unwrap();
        assert_eq!(u32::from_le_bytes(packet[0..4].try_into().unwrap()),MAGIC);
        assert_eq!(packet[4],SCAN_RESP);
        assert_eq!(u16::from_le_bytes([packet[8],packet[9]]) as usize,NETWORK_INFO_SIZE);
        assert_eq!(decompress_zeros(&packet[HEADER..],NETWORK_INFO_SIZE).unwrap(),raw);
    }
    #[test]
    fn sword_trade_advertisement_has_seed_and_crc() {
        let a=build_sword_trade_advertisement();
        assert_eq!(a.len(),0x180);
        assert_ne!(&a[0..4],&[0,0,0,0]);
        assert_ne!(&a[12..16],&[0,0,0,0]);
        assert_eq!(u16::from_le_bytes([a[0x18],a[0x19]]),crc16_arc(&a[0x1a..]));
        assert_eq!(a[8],5); assert_eq!(a[9],0x18);
    }
    #[test]
    fn network_info_contains_host_and_advertisement() {
        let ip=Ipv4Addr::new(192,168,1,20); let mac=node_mac(ip);
        let app=build_sword_trade_advertisement();
        let info=build_network_info(ip,mac,[7u8;16],&app,60001,7,b"Rustendo").unwrap();
        assert_eq!(info.len(),NETWORK_INFO_SIZE);
        assert_eq!(info[OFF_NODE_COUNT],1);
        assert_eq!(info[OFF_ADVERTISE_SIZE..OFF_ADVERTISE_SIZE+2],(0x180u16).to_le_bytes());
        assert_eq!(&info[OFF_ADVERTISE_DATA..OFF_ADVERTISE_DATA+0x180],app.as_slice());
        assert_eq!(&info[OFF_NODES..OFF_NODES+4],&[20,1,168,192]);
    }
}
