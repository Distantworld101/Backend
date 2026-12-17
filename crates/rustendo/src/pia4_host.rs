//! Sword/Shield Pia v4 LDN station, reliable windows, broadcast snapshots and peer relay.
//! Full trade/raid/adventure application state machines remain separate.
use anyhow::{bail, Context};
use std::{collections::BTreeMap, net::{Ipv4Addr,SocketAddr,SocketAddrV4}, time::{Duration, Instant}};
use tokio::net::UdpSocket;

const STATION_PROTOCOL:u8=0x14;
const LOCAL_PROTOCOL:u8=0x24;
const MESH_PROTOCOL:u8=0x18;
const RTT_PROTOCOL:u8=0x58;
const JOIN_REQUEST:u8=0x01;
const CONNECTION_REQUEST:u8=0x01;
const CONNECTION_RESPONSE:u8=0x02;
const UPDATE_SESSION_ACK:u8=0x21;
const PIA_PORT:u16=12345;

#[derive(Clone)]
struct Station {
    ip:Ipv4Addr, advertised_ip:Ipv4Addr, remote:SocketAddr, mac:[u8;6], index:u8, constant:u64, variable:u32,
    location:Option<Vec<u8>>, update_acked:u32, joined:bool,
}

struct PendingReliable {
    payload:Vec<u8>,
    outer_flags:u8,
    outer_destination:u64,
    last_sent:Instant,
    retries:u8,
}

pub struct Pia4Host {
    network_id:u32, session_key:[u8;16], host_ip:Ipv4Addr, host_mac:[u8;6], mode:crate::pokemon_sword_modes::GameMode, relay_mode:bool,
    host_constant:u64, host_variable:u32, service_variable:u32, local_network_id:u32,
    host_location:Vec<u8>, host_remote:Option<SocketAddr>, stations:BTreeMap<Ipv4Addr,Station>,
    broadcast_rx:BTreeMap<(Ipv4Addr,u32),crate::pia4_broadcast::Receiver>,
    broadcast_tx:BTreeMap<(Ipv4Addr,u32),crate::pia4_broadcast::Sender>,
    broadcast_last:BTreeMap<(Ipv4Addr,u32),Instant>, peer_snapshots:BTreeMap<Ipv4Addr,Vec<u8>>,
    host_snapshot:Option<Vec<u8>>,
    reliable_rx:BTreeMap<(Ipv4Addr,u8,u32),crate::pia4_reliable::ReliableRx>,
    mesh_rx:BTreeMap<(Ipv4Addr,u32),crate::pia4_reliable::ReliableRx>,
    reliable_tx:BTreeMap<(Ipv4Addr,u8,u32,u8),u16>,
    reliable_pending:BTreeMap<(Ipv4Addr,u8,u32,u8),BTreeMap<u16,PendingReliable>>,
    sync_rounds:BTreeMap<(Ipv4Addr,u32),crate::pokemon_sword_modes::SyncPingRound>,
    sequence:u32, mesh_counter:u32, last_update:Instant, last_mesh:Instant,
}

fn constant_id(mac:[u8;6])->u64 {
    ((mac[2] as u64)<<56)|((mac[4] as u64)<<48)|((mac[5] as u64)<<40)|
    ((mac[3] as u64)<<32)|((mac[1] as u64)<<24)|((mac[0] as u64)<<16)
}
fn service_variable_id(mac:[u8;6])->u32 { crc32fast::hash(&mac) }
fn env_hex(name:&str)->Option<Vec<u8>> {
    let value=std::env::var(name).ok()?;
    if value.len()%2!=0 { tracing::warn!("{name} must contain an even number of hex digits"); return None; }
    let mut out=Vec::with_capacity(value.len()/2);
    for i in (0..value.len()).step_by(2) {
        match u8::from_str_radix(&value[i..i+2],16) {
            Ok(byte)=>out.push(byte),
            Err(_)=>{tracing::warn!("{name} contains non-hexadecimal data");return None;}
        }
    }
    Some(out)
}
fn random_u32()->u32 { crate::util::random_u64() as u32 }
fn random_bytes<const N:usize>()->[u8;N] {
    let mut out=[0u8;N]; let mut off=0;
    while off<N { let b=crate::util::random_u64().to_le_bytes(); let n=(N-off).min(8); out[off..off+n].copy_from_slice(&b[..n]); off+=n; }
    out
}

fn station_location(ip:Ipv4Addr,constant:u64,variable:u32,service:u32)->Vec<u8> {
    // Sword's 0x14 station location: empty public route, private IPv4:12345, relay tuple,
    // then constant/variable/service IDs and the local NAT capability bytes.
    let mut out=Vec::with_capacity(40);
    out.extend_from_slice(&[2,6]); out.extend_from_slice(&[0,0]);
    out.extend_from_slice(&ip.octets()); out.extend_from_slice(&PIA_PORT.to_be_bytes());
    out.extend_from_slice(&[0;6]);
    out.extend_from_slice(&constant.to_be_bytes());
    out.extend_from_slice(&variable.to_be_bytes());
    out.extend_from_slice(&service.to_be_bytes());
    out.extend_from_slice(&[0,0,0,1]);
    out
}

fn parse_station_location(data:&[u8])->anyhow::Result<(usize,u64,u32)> {
    if data.len()<2 { bail!("short Pia station location"); }
    let a=data[0] as usize; let b=data[1] as usize;
    let tail=2usize.checked_add(a).and_then(|v|v.checked_add(b)).context("bad station address lengths")?;
    let size=tail+26;
    if size>data.len() || a>18 || b>18 { bail!("invalid Pia station location size"); }
    let constant=u64::from_be_bytes(data[tail+6..tail+14].try_into()?);
    let variable=u32::from_be_bytes(data[tail+14..tail+18].try_into()?);
    Ok((size,constant,variable))
}

fn ack(ack_id:u32)->Vec<u8> { let mut v=vec![5,0,0,0]; v.extend_from_slice(&ack_id.to_be_bytes()); v }
fn relay_targets(stations:&BTreeMap<Ipv4Addr,Station>,sender:Ipv4Addr,destination:u64,
                   protocol:u8,port:u32,reliable_destinations:&[u64])->Vec<Ipv4Addr> {
    if protocol==0x80 && !reliable_destinations.is_empty() {
        return stations.values().filter(|s|s.ip!=sender && reliable_destinations.contains(&s.constant))
            .map(|s|s.ip).collect();
    }
    if protocol==MESH_PROTOCOL && port==1 {
        if destination==0 { return stations.keys().copied().filter(|ip|*ip!=sender).collect(); }
        return stations.values().filter(|s|s.ip!=sender && destination&(1u64<<s.index)!=0)
            .map(|s|s.ip).collect();
    }
    if destination==0 {
        stations.keys().copied().filter(|ip|*ip!=sender).collect()
    } else {
        stations.values().filter(|s|s.ip!=sender && s.constant==destination)
            .map(|s|s.ip).collect()
    }
}
fn last_ack_id(data:&[u8])->u32 { if data.len()<4 {0} else {u32::from_be_bytes(data[data.len()-4..].try_into().unwrap())} }

fn connection_request(target_constant:u64,target_variable:u32,location:&[u8],nat_location:u8,ack_id:u32)->Vec<u8> {
    let mut v=vec![CONNECTION_REQUEST,random_bytes::<1>()[0],9,1];
    v.extend_from_slice(&target_constant.to_be_bytes());
    v.extend_from_slice(&target_variable.to_be_bytes());
    v.push(nat_location);
    v.extend_from_slice(location);
    v.extend_from_slice(&ack_id.to_be_bytes());
    v
}

fn host_connection_response(joiner_constant:u64,joiner_variable:u32,ack_id:u32)->Vec<u8> {
    let mut out=vec![0u8;840];
    out[0..5].copy_from_slice(&[CONNECTION_RESPONSE,0,9,4,0]);
    out[5..13].copy_from_slice(&joiner_constant.to_be_bytes());
    out[13..17].copy_from_slice(&joiner_variable.to_be_bytes());
    out[0x11..0x21].copy_from_slice(&random_bytes::<16>());
    out[0x31..0x35].copy_from_slice(&random_bytes::<4>());
    out[0x35..0x39].copy_from_slice(&[1,1,1,0x20]);
    let name=b"Rustendo";
    out[0x88]=1; out[0x89..0x89+name.len()].copy_from_slice(name);
    out[0xb1..0xbc].copy_from_slice(&[0,1,0,1,1,2,1,1,0,0,0]);
    out[0xbc..0xf0].copy_from_slice(&random_bytes::<52>());
    let n=out.len(); out[n-4..].copy_from_slice(&ack_id.to_be_bytes());
    out
}

fn station_entry(location:&[u8],index:u8)->Vec<u8> {
    let mut out=vec![0u8;64];
    let n=location.len().min(62); out[..n].copy_from_slice(&location[..n]); out[62]=index; out
}

impl Pia4Host {
    pub fn new(network_id:u32,session_key:[u8;16],host_ip:Ipv4Addr,host_mac:[u8;6],mode:crate::pokemon_sword_modes::GameMode,relay_mode:bool)->Self {
        let host_constant=constant_id(host_mac);
        let host_variable=random_u32();
        let service_variable=service_variable_id(host_mac);
        let local_network_id=random_u32();
        let host_location=station_location(host_ip,host_constant,host_variable,service_variable);
        let host_snapshot=env_hex("LDN_HOST_SNAPSHOT_HEX").and_then(|bytes| {
            if bytes.len()==3456 {Some(bytes)} else {
                tracing::warn!(length=bytes.len(),"LDN_HOST_SNAPSHOT_HEX must be exactly 3456 bytes");
                None
            }
        });
        if host_snapshot.is_none() {
            tracing::info!("Link Trade host snapshot disabled; set LDN_HOST_SNAPSHOT_HEX to a valid 3456-byte retail snapshot");
        }
        Self {network_id,session_key,host_ip,host_mac,mode,relay_mode,host_constant,host_variable,service_variable,
            local_network_id,host_location,host_remote:None,stations:BTreeMap::new(),broadcast_rx:BTreeMap::new(),broadcast_tx:BTreeMap::new(),
            broadcast_last:BTreeMap::new(),peer_snapshots:BTreeMap::new(),host_snapshot,
            reliable_rx:BTreeMap::new(),mesh_rx:BTreeMap::new(),reliable_tx:BTreeMap::new(),reliable_pending:BTreeMap::new(),sync_rounds:BTreeMap::new(),sequence:1,mesh_counter:0,
            last_update:Instant::now()-Duration::from_secs(1),last_mesh:Instant::now()}
    }

    pub fn seat(&mut self,ip:Ipv4Addr,advertised_ip:Ipv4Addr,mac:[u8;6],index:u8)->anyhow::Result<()> {
        if self.stations.contains_key(&ip) {
            bail!("multiple Pia stations share source IP {ip}; disable LDN_PIA_RELAY for same-LAN clients");
        }
        let constant=constant_id(mac);
        self.stations.insert(ip,Station{ip,advertised_ip,
            remote:SocketAddr::V4(SocketAddrV4::new(ip,PIA_PORT)),mac,index,constant,variable:0,location:None,
            update_acked:0,joined:false});
        self.sequence=self.sequence.wrapping_add(1);
        tracing::info!(%ip,%advertised_ip,index,"Pia v4 station seated");
        Ok(())
    }
    pub fn set_host_remote(&mut self, remote:SocketAddr) { self.host_remote=Some(remote); }

    pub fn unseat(&mut self,ip:Ipv4Addr) {
        if self.stations.remove(&ip).is_some() {
            self.reliable_rx.retain(|(peer,_,_),_|*peer!=ip);
            self.mesh_rx.retain(|(peer,_),_|*peer!=ip);
            self.reliable_tx.retain(|(peer,_,_,_),_|*peer!=ip);
            self.reliable_pending.retain(|(peer,_,_,_),_|*peer!=ip);
            self.sync_rounds.retain(|(peer,_),_|*peer!=ip);
            self.broadcast_rx.retain(|(peer,_),_|*peer!=ip);
            self.broadcast_tx.retain(|(peer,_),_|*peer!=ip);
            self.broadcast_last.retain(|(peer,_),_|*peer!=ip);
            self.peer_snapshots.remove(&ip);
            self.sequence=self.sequence.wrapping_add(1);
        }
    }
    fn station_addr(&self,ip:Ipv4Addr)->SocketAddr {
        self.stations.get(&ip).map(|station|station.remote)
            .unwrap_or_else(||SocketAddr::V4(SocketAddrV4::new(ip,PIA_PORT)))
    }

    async fn send_message(&self,socket:&UdpSocket,ip:Ipv4Addr,protocol:u8,port:u32,
                          destination:u64,flags:u8,payload:&[u8])->anyhow::Result<()> {
        let message=crate::pia4::build_message(payload,protocol,port,destination,self.host_constant,flags)?;
        let nonce=random_bytes::<8>();
        let packet=crate::pia4::encrypt(&self.session_key,self.network_id,self.host_mac,nonce,&message)?;
        socket.send_to(&packet,self.station_addr(ip)).await?;
        Ok(())
    }

    fn local_update(&self)->Vec<u8> {
        let mut out=vec![0u8;0x30];
        out[0..4].copy_from_slice(&[1,0x11,73,0]);
        out[0x0c..0x10].copy_from_slice(&self.sequence.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&self.local_network_id.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.host_variable.to_le_bytes());
        out[0x18..0x1c].copy_from_slice(&self.service_variable.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&self.host_constant.to_le_bytes());
        out[0x28]=1;
        let mut nodes=Vec::new();
        nodes.push((self.host_ip,0u8));
        for st in self.stations.values() { nodes.push((st.advertised_ip,st.index)); }
        nodes.sort_by_key(|(_,rank)|*rank);
        for i in 0..8 {
            if let Some((ip,rank))=nodes.get(i) {
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&PIA_PORT.to_be_bytes());
                out.extend_from_slice(&[0,0,*rank]);
            } else {
                out.extend_from_slice(&[0;8]); out.push(255);
            }
        }
        out.push(0);
        out
    }

    fn mesh_entries(&self)->Vec<(Vec<u8>,u8)> {
        let mut entries=vec![(self.host_location.clone(),0)];
        for st in self.stations.values().filter(|s|s.joined) {
            if let Some(loc)=&st.location { entries.push((loc.clone(),st.index)); }
        }
        entries.sort_by_key(|(_,idx)|*idx);
        entries
    }

    fn join_response(&self,joiner:u8,ack_id:u32)->Vec<u8> {
        let entries=self.mesh_entries();
        let mut out=vec![2,entries.len() as u8,0,joiner,1,0,entries.len() as u8,0,2,0,8,0];
        out.extend_from_slice(&self.mesh_counter.to_be_bytes());
        for (loc,index) in entries { out.extend_from_slice(&station_entry(&loc,index)); }
        out.extend_from_slice(&ack_id.to_be_bytes());
        out
    }

    fn update_mesh(&self)->Vec<u8> {
        let entries=self.mesh_entries();
        let mut out=vec![0x20,entries.len() as u8,0,0];
        out.extend_from_slice(&self.mesh_counter.to_be_bytes());
        out.extend_from_slice(&[1,0,entries.len() as u8,0]);
        for (loc,index) in entries { out.extend_from_slice(&station_entry(&loc,index)); }
        out.resize(12+8*64,0);
        out
    }

    pub async fn tick(&mut self,socket:&UdpSocket)->anyhow::Result<()> {
        let retry_after=Duration::from_millis(std::env::var("LDN_PIA_RETRY_MS")
            .ok().and_then(|v|v.parse().ok()).unwrap_or(500));
        let now=Instant::now();
        let mut retransmit=Vec::new();
        let mut expired=Vec::new();
        for (key,pending) in &mut self.reliable_pending {
            for (seq,item) in pending.iter_mut() {
                if now.duration_since(item.last_sent)>=retry_after {
                    if item.retries>=10 { expired.push((*key,*seq)); }
                    else {
                        item.last_sent=now;
                        item.retries+=1;
                        retransmit.push((*key,item.payload.clone(),item.outer_flags,item.outer_destination));
                    }
                }
            }
        }
        for (key,seq) in expired {
            if let Some(p)=self.reliable_pending.get_mut(&key) { p.remove(&seq); }
            tracing::warn!(peer=%key.0,protocol=key.1,port=key.2,stream=key.3,sequence=seq,
                "Sword reliable message exhausted retransmissions");
        }
        self.reliable_pending.retain(|_,p|!p.is_empty());
        for ((ip,protocol,port,_stream),payload,flags,destination) in retransmit {
            self.send_message(socket,ip,protocol,port,destination,flags,&payload).await?;
        }
        let broadcast_keys:Vec<(Ipv4Addr,u32)>=self.broadcast_tx.keys().copied().collect();
        for key@(ip,port) in broadcast_keys {
            let due=self.broadcast_last.get(&key).is_none_or(|last|
                now.duration_since(*last)>=Duration::from_millis(100));
            if !due { continue; }
            let packet=self.broadcast_tx.get_mut(&key).unwrap().next_packet()?;
            if let Some((payload,compressed))=packet {
                let destination=self.stations.get(&ip).map(|station|station.constant).unwrap_or(0);
                let flags=0x09 | if compressed {0x10}else{0};
                self.send_message(socket,ip,0x84,port,destination,flags,&payload).await?;
                self.broadcast_last.insert(key,now);
            }
        }
        if !self.stations.is_empty() && now.duration_since(self.last_update)>=Duration::from_millis(100)
            && self.stations.values().any(|s|s.update_acked<self.sequence) {
            let payload=self.local_update();
            let ips:Vec<Ipv4Addr>=self.stations.keys().copied().collect();
            for ip in ips { self.send_message(socket,ip,LOCAL_PROTOCOL,0,0,0x09,&payload).await?; }
            self.last_update=now;
        }
        if now.duration_since(self.last_mesh)>=Duration::from_secs(2) {
            let updates:Vec<(Ipv4Addr,u8)>=self.stations.values().filter(|s|s.joined)
                .map(|s|(s.ip,s.index)).collect();
            let payload=self.update_mesh();
            for (ip,index) in updates {
                self.send_message(socket,ip,MESH_PROTOCOL,1,1u64<<index,0x01,&payload).await?;
            }
            self.last_mesh=now;
        }
        Ok(())
    }

    /// Relay an application datagram through the host. The outer GCM IV is re-authenticated
    /// with the host MAC so receivers can validate the packet from the host's advertised
    /// LDN address; the inner Pia source/destination station IDs remain unchanged.
    async fn relay_message(&self, socket:&UdpSocket, sender_ip:Ipv4Addr,
                           message:&crate::pia4::Message)->anyhow::Result<()> {
        // Station/local-session/mesh control traffic is terminated by this host, never relayed.
        if message.protocol==STATION_PROTOCOL || message.protocol==LOCAL_PROTOCOL || (message.protocol==MESH_PROTOCOL && message.port==0) {
            return Ok(());
        }
        let reliable_destinations=if message.protocol==0x80 {
            crate::pia4_reliable::ReliableFrame::parse(&message.payload)
                .map(|frame|frame.destinations).unwrap_or_default()
        } else { Vec::new() };
        let targets=relay_targets(&self.stations,sender_ip,message.destination,
            message.protocol,message.port,&reliable_destinations);
        let to_host=sender_ip!=self.host_ip && self.host_remote.is_some()
            && (message.destination==0 || message.destination==self.host_constant
                || reliable_destinations.contains(&self.host_constant)
                || (message.protocol==MESH_PROTOCOL && message.port==1 && message.destination&1!=0));
        if targets.is_empty() && !to_host {
            tracing::trace!(%sender_ip, mode=?self.mode, destination=message.destination, protocol=message.protocol,
                "Pia relay has no matching peer");
            return Ok(());
        }
        // parse_messages inflates a compressed Pia message. Recompress it before
        // restoring the outer compression bit, otherwise the receiver would inflate
        // an uncompressed payload and silently discard it.
        let payload=if message.flags & 0x10 != 0 {
            use std::io::Write;
            let mut encoder=flate2::write::ZlibEncoder::new(Vec::new(),flate2::Compression::default());
            if message.protocol==0x84 {
                if message.payload.len()<12 { bail!("short Pia 0x84 fragment prefix"); }
                encoder.write_all(&message.payload[12..])?;
                let mut packed=message.payload[..12].to_vec();
                packed.extend_from_slice(&encoder.finish()?);
                packed
            } else {
                encoder.write_all(&message.payload)?;
                encoder.finish()?
            }
        } else {
            message.payload.clone()
        };
        let plaintext=crate::pia4::build_message(
            &payload, message.protocol, message.port, message.destination,
            message.source, message.flags,
        )?;
        for target in targets {
            let nonce=random_bytes::<8>();
            let packet=crate::pia4::encrypt(
                &self.session_key,self.network_id,self.host_mac,nonce,&plaintext,
            )?;
            socket.send_to(&packet,self.station_addr(target)).await?;
        }
        if to_host {
            if let Some(remote)=self.host_remote {
                let nonce=random_bytes::<8>();
                let packet=crate::pia4::encrypt(
                    &self.session_key,self.network_id,self.host_mac,nonce,&plaintext,
                )?;
                socket.send_to(&packet,remote).await?;
            }
        }
        Ok(())
    }

    async fn send_reliable_reply(&mut self,socket:&UdpSocket,ip:Ipv4Addr,station_constant:u64,
                                 station_index:u8,protocol:u8,port:u32,stream:u8,payload:&[u8])->anyhow::Result<()> {
        let key=(ip,protocol,port,stream);
        let sequence=self.reliable_tx.get(&key).copied().unwrap_or(1);
        let lowest_pending=self.reliable_pending.get(&key)
            .and_then(|pending|pending.keys().next().copied()).unwrap_or(sequence);
        self.reliable_tx.insert(key,sequence.wrapping_add(1));
        let destinations=if protocol==0x80 { vec![station_constant] } else { Vec::new() };
        let mut frame=crate::pia4_reliable::build_data_frame(
            stream,sequence,lowest_pending,&destinations,payload,sequence==1,
        )?;
        let outer_flags=if protocol==0x80 {
            use std::io::Write;
            let mut encoder=flate2::write::ZlibEncoder::new(Vec::new(),flate2::Compression::default());
            encoder.write_all(&frame)?;
            frame=encoder.finish()?;
            0x19
        } else { 0x09 };
        let outer_destination=if protocol==MESH_PROTOCOL {1u64<<station_index}
            else if protocol==0x80 {0} else {station_constant};
        self.send_message(socket,ip,protocol,port,outer_destination,outer_flags,&frame).await?;
        self.reliable_pending.entry(key).or_default().insert(sequence,PendingReliable {
            payload:frame,outer_flags,outer_destination,last_sent:Instant::now(),retries:0,
        });
        Ok(())
    }

    fn acknowledge_reliable(&mut self,key:(Ipv4Addr,u8,u32,u8),frame:&crate::pia4_reliable::ReliableFrame) {
        if frame.is_application_data() || frame.payload.len()!=crate::pia4_reliable::ACK_SIZE { return; }
        let slots=if frame.destinations.len()==1 { 0..8 } else { 0..32 };
        let mut found=None;
        for slot in slots {
            let start=slot*19;
            if start+3<=frame.payload.len() && frame.payload[start]==frame.stream_id {
                found=Some(u16::from_be_bytes([frame.payload[start+1],frame.payload[start+2]]));
                break;
            }
        }
        let Some(ack_id)=found else { return; };
        let empty=if let Some(pending)=self.reliable_pending.get_mut(&key) {
            pending.retain(|seq,_| {
                let distance=ack_id.wrapping_sub(*seq);
                distance==0 || distance>=0x8000
            });
            pending.is_empty()
        } else { false };
        if empty { self.reliable_pending.remove(&key); }
    }

    async fn handle_broadcast(&mut self,socket:&UdpSocket,ip:Ipv4Addr,station_constant:u64,
                              message:&crate::pia4::Message)->anyhow::Result<()> {
        if message.port==0 {
            if let Some(sender)=self.broadcast_tx.get_mut(&(ip,0)) {
                sender.observe(&message.payload)?;
            }
            return Ok(());
        }
        if message.port!=1 { return Ok(()); }
        let replies={
            let receiver=self.broadcast_rx.entry((ip,1)).or_default();
            receiver.feed(&message.payload)?
        };
        // A host without a valid snapshot must not acknowledge the joiner's transfer:
        // the retail joiner retries until the host can answer with its own snapshot.
        if self.host_snapshot.is_some() {
            for reply in replies {
                self.send_message(socket,ip,0x84,1,station_constant,0x09,&reply).await?;
            }
        }
        let complete=self.broadcast_rx.get(&(ip,1)).is_some_and(|receiver|receiver.complete());
        if complete && !self.peer_snapshots.contains_key(&ip) {
            let snapshot=self.broadcast_rx.get(&(ip,1)).and_then(|receiver|receiver.payload());
            if let Some(snapshot)=snapshot {
                tracing::info!(%ip,length=snapshot.len(),"received Sword peer snapshot");
                self.peer_snapshots.insert(ip,snapshot);
                if let Some(host_snapshot)=self.host_snapshot.as_deref() {
                    let (sender,_initial_control)=crate::pia4_broadcast::Sender::new(
                        host_snapshot,crate::pia4_broadcast::DEFAULT_CHUNK_SIZE,
                    )?;
                    self.broadcast_tx.insert((ip,0),sender);
                    self.broadcast_last.insert((ip,0),Instant::now()-Duration::from_millis(100));
                }
            }
        }
        Ok(())
    }

    async fn handle_mesh_reliable(&mut self,socket:&UdpSocket,ip:Ipv4Addr,
                                  station_constant:u64,message:&crate::pia4::Message)->anyhow::Result<()> {
        let frame=match crate::pia4_reliable::ReliableFrame::parse(&message.payload) {
            Ok(frame)=>frame,
            Err(error)=>{tracing::trace!(%ip,error=%error,"invalid Sword mesh reliable frame");return Ok(());}
        };
        if !frame.is_application_data() || frame.sequence==0 { return Ok(()); }
        let addressed=message.destination==0 || message.destination&(1u64<<0)!=0;
        if !addressed { return Ok(()); }
        let accepted=self.mesh_rx.entry((ip,message.port)).or_default().observe(&frame).is_some();
        if !accepted { return Ok(()); }
        if frame.payload.len()>=4 {
            let ack_id=u32::from_be_bytes(frame.payload[frame.payload.len()-4..].try_into()?);
            let mut ack=vec![5,0,0,0];
            ack.extend_from_slice(&ack_id.to_be_bytes());
            self.send_message(socket,ip,STATION_PROTOCOL,0,station_constant,0x09,&ack).await?;
        }
        // Other mesh control messages are relayed; version-4 leave/migration responses are not synthesized here.
        Ok(())
    }

    async fn handle_reliable(&mut self,socket:&UdpSocket,ip:Ipv4Addr,station_index:u8,
                             station_constant:u64,message:&crate::pia4::Message)->anyhow::Result<()> {
        if !matches!(message.protocol,0x7c|0x80) { return Ok(()); }
        let frame=match crate::pia4_reliable::ReliableFrame::parse(&message.payload) {
            Ok(frame)=>frame,
            Err(error)=>{tracing::trace!(%ip,error=%error,"invalid Sword reliable frame");return Ok(());}
        };
        let rx_key=(ip,message.protocol,message.port);
        let tx_key=(ip,message.protocol,message.port,frame.stream_id);
        let addressed_to_host=message.destination==self.host_constant
            || frame.destinations.iter().any(|id|*id==self.host_constant);
        if !addressed_to_host { return Ok(()); }
        if !frame.is_application_data() {
            self.acknowledge_reliable(tx_key,&frame);
            return Ok(());
        }
        let (next,completed_messages)={
            let rx=self.reliable_rx.entry(rx_key).or_default();
            rx.observe_messages(&frame)
        };
        if let Some(next_sequence)=next {
            let ack=crate::pia4_reliable::build_ack_frame(
                frame.stream_id,next_sequence,
                if message.protocol==0x80 {Some(station_constant)} else {None},
                if message.protocol==0x80 {Some(0)} else {None},
            );
            let ack_destination=if message.protocol==0x80 {0} else {station_constant};
            if message.protocol==0x80 {
                use std::io::Write;
                let mut encoder=flate2::write::ZlibEncoder::new(Vec::new(),flate2::Compression::default());
                encoder.write_all(&ack)?;
                let compressed=encoder.finish()?;
                self.send_message(socket,ip,message.protocol,message.port,ack_destination,0x19,&compressed).await?;
            } else {
                self.send_message(socket,ip,message.protocol,message.port,ack_destination,0x09,&ack).await?;
            }
        }
        // Sync messages are dispatched only after all reliable fragments have been
        // received in sequence and the complete application payload is reconstructed.
        for payload in completed_messages {
            if message.protocol==0x7c && message.port==0 && payload.len()>=4 {
                let message_id=u32::from_le_bytes(payload[..4].try_into()?);
                if crate::pokemon_sword_modes::SYNC_MESSAGE_IDS.contains(&message_id) {
                    let responses={
                        let round=self.sync_rounds.entry((ip,message_id)).or_default();
                        round.feed(message_id,&payload[4..])
                    };
                    for (protocol,port,response) in responses {
                        self.send_reliable_reply(socket,ip,station_constant,station_index,protocol,port,frame.stream_id,&response).await?;
                    }
                }
            }
        }
        tracing::trace!(%ip,mode=?self.mode,station_index,protocol=message.protocol,port=message.port,
            stream=frame.stream_id,sequence=frame.sequence,"Sword reliable frame handled");
        Ok(())
    }

    /// Process a PIA datagram originating from the RyuLDN room owner, represented by
    /// this host's station identity. Replies to this identity are sent through host_remote.
    pub async fn on_host_datagram(&mut self,socket:&UdpSocket,data:&[u8],src:SocketAddr)->anyhow::Result<()> {
        self.host_remote=Some(src);
        let plain=match crate::pia4::decrypt(data,&self.session_key,self.network_id,self.host_mac) {
            Ok(p)=>p, Err(e)=>{tracing::trace!(error=%e,"unauthenticated host Pia datagram");return Ok(())}
        };
        for message in crate::pia4::parse_messages(&plain)? {
            self.relay_message(socket,self.host_ip,&message).await?;
        }
        Ok(())
    }

    pub async fn on_datagram(&mut self,socket:&UdpSocket,data:&[u8],src:SocketAddr)->anyhow::Result<()> {
        let src_ip=match src.ip() { std::net::IpAddr::V4(ip)=>ip,_=>return Ok(()) };
        let Some(station)=self.stations.get_mut(&src_ip) else { return Ok(()); };
        station.remote=src;
        let mac=station.mac;
        let index=station.index;
        let constant=station.constant;
        let plain=match crate::pia4::decrypt(data,&self.session_key,self.network_id,mac) {
            Ok(p)=>p, Err(e)=>{tracing::trace!(%src_ip,error=%e,"unauthenticated Pia datagram");return Ok(());}
        };
        let messages=crate::pia4::parse_messages(&plain)?;
        for m in messages {
            match m.protocol {
                LOCAL_PROTOCOL if m.payload.len()>=0x14 && m.payload[1]==UPDATE_SESSION_ACK => {
                    let seq=u32::from_le_bytes(m.payload[0x0c..0x10].try_into()?);
                    if let Some(st)=self.stations.get_mut(&src_ip) { st.update_acked=st.update_acked.max(seq); }
                }
                STATION_PROTOCOL => self.handle_station(socket,src_ip,index,constant,&m.payload).await?,
                0x7c | 0x80 => {
                    self.handle_reliable(socket,src_ip,index,constant,&m).await?;
                    self.relay_message(socket,src_ip,&m).await?;
                }
                0x84 => {
                    self.handle_broadcast(socket,src_ip,constant,&m).await?;
                    self.relay_message(socket,src_ip,&m).await?;
                }
                MESH_PROTOCOL if m.port==1 => {
                    self.handle_mesh_reliable(socket,src_ip,constant,&m).await?;
                    self.relay_message(socket,src_ip,&m).await?;
                },
                RTT_PROTOCOL if m.payload.len()>=16 => {
                    let mut response=m.payload.clone();
                    response[0]=1;
                    self.send_message(socket,src_ip,RTT_PROTOCOL,m.port,constant,0x09,&response).await?;
                    self.relay_message(socket,src_ip,&m).await?;
                }
                MESH_PROTOCOL if m.port==0 && m.payload.first()==Some(&JOIN_REQUEST) => {
                    let ack_id=last_ack_id(&m.payload);
                    self.send_message(socket,src_ip,STATION_PROTOCOL,0,0,0x01,&ack(ack_id)).await?;
                    { let st=self.stations.get_mut(&src_ip).context("unknown Pia station")?; st.joined=true; }
                    self.mesh_counter=self.mesh_counter.wrapping_add(1);
                    let response=self.join_response(index,random_u32());
                    self.send_message(socket,src_ip,MESH_PROTOCOL,0,1u64<<index,0x01,&response).await?;
                    tracing::info!(%src_ip,index,"Pia v4 mesh join accepted");
                }
                _=> {
                    tracing::trace!(%src_ip,protocol=m.protocol,port=m.port,"Pia v4 application message received");
                    self.relay_message(socket,src_ip,&m).await?;
                },
            }
        }
        Ok(())
    }

    async fn handle_station(&mut self,socket:&UdpSocket,ip:Ipv4Addr,index:u8,constant:u64,body:&[u8])->anyhow::Result<()> {
        match body.first().copied() {
            Some(CONNECTION_REQUEST) if body.len()>=21 => {
                self.send_message(socket,ip,STATION_PROTOCOL,0,0,0x01,&ack(last_ack_id(body))).await?;
                let target=u64::from_be_bytes(body[4..12].try_into()?);
                if target!=self.host_constant { return Ok(()); }
                let loc=&body[17..body.len()-4];
                let (loc_size,joiner_constant,joiner_variable)=parse_station_location(loc)?;
                let mut loc=loc[..loc_size].to_vec();
                if self.relay_mode && loc.len()>=8 { loc[4..8].copy_from_slice(&self.host_ip.octets()); }
                if let Some(st)=self.stations.get_mut(&ip) {
                    st.variable=joiner_variable; st.location=Some(loc);
                }
                let ack_id=random_u32();
                let request=connection_request(constant,joiner_variable,&self.host_location,body[1],ack_id);
                self.send_message(socket,ip,STATION_PROTOCOL,0,0,0x01,&request).await?;
                tracing::debug!(%ip,index,joiner_constant,joiner_variable,"Pia station connection request answered");
            }
            Some(CONNECTION_RESPONSE) => {
                self.send_message(socket,ip,STATION_PROTOCOL,0,0,0x01,&ack(last_ack_id(body))).await?;
                let (joiner_constant,joiner_variable)=self.stations.get(&ip)
                    .map(|s|(s.constant,s.variable)).unwrap_or((constant,0));
                let response=host_connection_response(joiner_constant,joiner_variable,random_u32());
                self.send_message(socket,ip,STATION_PROTOCOL,0,0,0x01,&response).await?;
                tracing::debug!(%ip,index,"Pia station connection accepted");
            }
            Some(5) => tracing::trace!(%ip,"Pia station ack received"),
            Some(3) => {
                self.send_message(socket,ip,STATION_PROTOCOL,0,0,0x01,&[4]).await?;
                self.unseat(ip);
            }
            _=>{}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sword_station_location_roundtrips_ids() {
        let ip=Ipv4Addr::new(192,168,1,10);
        let loc=station_location(ip,0x1122334455667788,0xaabbccdd,0x01020304);
        let (size,constant,variable)=parse_station_location(&loc).unwrap();
        assert_eq!(size,loc.len());
        assert_eq!(constant,0x1122334455667788);
        assert_eq!(variable,0xaabbccdd);
    }
    #[test]
    fn pia_relay_routes_unicast_by_station_id_and_broadcast_to_other_peers() {
        let mut host=Pia4Host::new(0x12345678,[7;16],Ipv4Addr::new(192,168,1,10),[2,0,192,168,1,10],crate::pokemon_sword_modes::GameMode::LinkTrade,false);
        let a=Ipv4Addr::new(192,168,1,11);
        let b=Ipv4Addr::new(192,168,1,12);
        host.seat(a,a,[2,0,192,168,1,11],1).unwrap();
        host.seat(b,b,[2,0,192,168,1,12],2).unwrap();
        let a_id=host.stations[&a].constant;
        assert_eq!(relay_targets(&host.stations,b,a_id,0x7c,0,&[]),vec![a]);
        assert_eq!(relay_targets(&host.stations,a,0,0x7c,0,&[]),vec![b]);
        assert!(relay_targets(&host.stations,a,0xdeadbeef,0x7c,0,&[]).is_empty());
        assert_eq!(relay_targets(&host.stations,a,1u64<<2, MESH_PROTOCOL,1,&[]),vec![b]);
    }

    #[test]
    fn broadcast_reliable_routes_by_inner_station_constant() {
        let mut host=Pia4Host::new(0x12345678,[7;16],Ipv4Addr::new(192,168,1,10),
            [2,0,192,168,1,10],crate::pokemon_sword_modes::GameMode::LinkTrade,false);
        let a=Ipv4Addr::new(192,168,1,11);
        let b=Ipv4Addr::new(192,168,1,12);
        host.seat(a,a,[2,0,192,168,1,11],1).unwrap();
        host.seat(b,b,[2,0,192,168,1,12],2).unwrap();
        let b_id=host.stations[&b].constant;
        assert_eq!(relay_targets(&host.stations,a,0,0x80,0,&[b_id]),vec![b]);
    }

    #[test]
    fn relay_mode_advertises_host_address_for_remote_station() {
        let host_ip=Ipv4Addr::new(203,0,113,10);
        let peer_ip=Ipv4Addr::new(198,51,100,20);
        let mut host=Pia4Host::new(0x12345678,[7;16],host_ip,[2,0,203,0,113,10],crate::pokemon_sword_modes::GameMode::LinkTrade,true);
        host.seat(peer_ip,host_ip,[2,0,198,51,100,20],1).unwrap();
        let update=host.local_update();
        assert_eq!(&update[0x30+9..0x30+13],&host_ip.octets());
        assert_eq!(host.station_addr(peer_ip).ip(),std::net::IpAddr::V4(peer_ip));
    }

    #[test]
    fn local_update_and_two_station_mesh_response_have_expected_sizes() {
        let host=Pia4Host::new(0x12345678,[7;16],Ipv4Addr::new(192,168,1,10),[2,0,192,168,1,10],crate::pokemon_sword_modes::GameMode::LinkTrade,false);
        let update=host.local_update();
        assert_eq!(update.len(),0x30+8*9+1);
        assert_eq!(&update[..4],&[1,0x11,73,0]);
        let mut host=host;
        host.seat(Ipv4Addr::new(192,168,1,11),Ipv4Addr::new(192,168,1,11),[2,0,192,168,1,11],1).unwrap();
        let st=host.stations.get_mut(&Ipv4Addr::new(192,168,1,11)).unwrap();
        st.location=Some(station_location(st.ip,st.constant,0x1234,0x5678));
        st.joined=true;
        let response=host.join_response(1,0x12345678);
        assert_eq!(response.len(),0x10+2*64+4);
        assert_eq!(response[0],2);
    }
}
