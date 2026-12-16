//! Sword/Shield Pia v4 AES-GCM and message framing primitives.
//! Packet layout and LDN key/IV derivation are based on documented retail Sword 1.3.2 captures.
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::{aead::{AeadInPlace, KeyInit}, Aes128Gcm, Nonce, Tag};
use anyhow::{bail, Context};

pub const MAGIC: [u8;4] = [0x32,0xab,0x98,0x64];
pub const VERSION: u8 = 4;
pub const HEADER_SIZE: usize = 0x20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub flags: u8,
    pub protocol: u8,
    pub port: u32,
    pub destination: u64,
    pub source: u64,
    pub payload: Vec<u8>,
}

pub fn session_key(game_key: &[u8;16], seed: u32) -> [u8;16] {
    let mut s = [0u32;4];
    let mut t = seed;
    for i in 1..=4 {
        t ^= t >> 30;
        t = t.wrapping_mul(0x6c07_8965).wrapping_add(i);
        s[i-1] = t;
    }
    let mut random = [0u8;16];
    for i in 0..4 {
        let s0=s[0]; let s3=s[3];
        let mut x=s0 ^ s0.wrapping_shl(11);
        x ^= x >> 8; x ^= s3; x ^= s3 >> 19;
        s=[s[1],s[2],s3,x];
        random[i*4..i*4+4].copy_from_slice(&x.to_le_bytes());
    }
    let cipher=Aes128::new_from_slice(game_key).expect("AES-128 key");
    let mut block=aes::cipher::generic_array::GenericArray::clone_from_slice(&random);
    cipher.encrypt_block(&mut block);
    block.into()
}

pub fn iv(network_id: u32, source_mac: [u8;6], nonce: [u8;8]) -> [u8;12] {
    let mut input=Vec::with_capacity(10);
    input.extend_from_slice(&network_id.to_le_bytes());
    input.extend_from_slice(&source_mac);
    let crc=crc32fast::hash(&input).to_be_bytes();
    let mut out=[0u8;12]; out[..3].copy_from_slice(&crc[..3]); out[3]=0; out[4..].copy_from_slice(&nonce); out
}

pub fn decrypt(datagram: &[u8], key: &[u8;16], network_id: u32, source_mac: [u8;6]) -> anyhow::Result<Vec<u8>> {
    if datagram.len()<HEADER_SIZE || datagram[..4]!=MAGIC || datagram[4]&0x7f!=VERSION { bail!("not a Pia v4 datagram"); }
    if datagram[4]&0x80==0 { return Ok(datagram[HEADER_SIZE..].to_vec()); }
    let nonce: [u8;8]=datagram[8..16].try_into()?;
    let iv=iv(network_id,source_mac,nonce);
    let cipher=Aes128Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES key"))?;
    let mut body=datagram[HEADER_SIZE..].to_vec();
    cipher.decrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut body, Tag::from_slice(&datagram[16..32]))
        .map_err(|_| anyhow::anyhow!("Pia AES-GCM authentication failed"))?;
    Ok(body)
}

pub fn parse_messages(plain: &[u8]) -> anyhow::Result<Vec<Message>> {
    let mut messages=Vec::new(); let mut offset=0usize;
    let mut fields=[0u64;5];
    while offset<plain.len() {
        let present=plain[offset];
        if present==0xff { break; }
        if present==0 && messages.is_empty() { bail!("first Pia header cannot inherit"); }
        offset+=1;
        for (bit,width,index) in [(1u8,1usize,0usize),(2,2,1),(4,4,2),(8,8,3),(16,8,4)] {
            if present&bit!=0 {
                if offset+width>plain.len() { bail!("truncated Pia header"); }
                let mut value=0u64;
                for byte in &plain[offset..offset+width] { value=(value<<8)|*byte as u64; }
                fields[index]=value; offset+=width;
            }
        }
        let size=fields[1] as usize;
        if size>plain.len().saturating_sub(offset) { bail!("Pia message exceeds payload"); }
        let proto_port=fields[2] as u32;
        messages.push(Message { flags:fields[0] as u8, protocol:(proto_port>>24) as u8,
            port:proto_port&0x00ff_ffff, destination:fields[3], source:fields[4],
            payload:plain[offset..offset+size].to_vec() });
        offset=(offset+size+3)&!3;
    }
    Ok(messages)
}

pub fn encrypt(key: &[u8;16], network_id: u32, source_mac: [u8;6], nonce: [u8;8], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let iv=iv(network_id,source_mac,nonce);
    let cipher=Aes128Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid AES key"))?;
    let mut body=plaintext.to_vec();
    let rem=body.len()%16;
    if rem!=0 { body.extend(std::iter::repeat(0xff).take(16-rem)); }
    let tag=cipher.encrypt_in_place_detached(Nonce::from_slice(&iv),b"",&mut body)
        .map_err(|_| anyhow::anyhow!("Pia encryption failed"))?;
    let mut out=Vec::with_capacity(HEADER_SIZE+body.len());
    out.extend_from_slice(&MAGIC); out.push(0x80|VERSION); out.push(0); out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&nonce); out.extend_from_slice(&tag); out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn message_roundtrip_parse() {
        let mut p=vec![0x7f,0x09,0,3,0x24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,2,3,0];
        let parsed=parse_messages(&p).unwrap();
        assert_eq!(parsed.len(),1); assert_eq!(parsed[0].protocol,0x24); assert_eq!(parsed[0].payload,vec![1,2,3]);
        p.clear();
    }
}
