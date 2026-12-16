//! Sword/Shield Pia v4 AES-GCM and message framing primitives.
//! Packet layout and LDN key/IV derivation are based on documented retail Sword 1.3.2 captures.
use anyhow::bail;
use std::io::Read;
use ring::aead::{self, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};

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

const SBOX: [u8;256] = [
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16];
fn xtime(x:u8)->u8 { (x<<1) ^ (if x&0x80!=0 {0x1b} else {0}) }
fn aes128_encrypt_block(key:&[u8;16], input:&[u8;16])->[u8;16] {
    let mut rk=[0u8;176]; rk[..16].copy_from_slice(key);
    let mut generated=16usize; let mut rcon=1u8;
    while generated<176 {
        let mut t=[rk[generated-4],rk[generated-3],rk[generated-2],rk[generated-1]];
        if generated%16==0 {
            t.rotate_left(1); for b in &mut t { *b=SBOX[*b as usize]; }
            t[0]^=rcon; rcon=xtime(rcon);
        }
        for b in t { rk[generated]=rk[generated-16]^b; generated+=1; }
    }
    let mut s=*input;
    for i in 0..16 { s[i]^=rk[i]; }
    for round in 1..=10 {
        for b in &mut s { *b=SBOX[*b as usize]; }
        let old=s;
        for row in 0..4 { for col in 0..4 { s[row+4*col]=old[row+4*((col+row)%4)]; } }
        if round!=10 {
            for col in 0..4 {
                let i=4*col; let a=[s[i],s[i+1],s[i+2],s[i+3]];
                let x=a[0]^a[1]^a[2]^a[3];
                s[i]=a[0]^x^xtime(a[0]^a[1]);
                s[i+1]=a[1]^x^xtime(a[1]^a[2]);
                s[i+2]=a[2]^x^xtime(a[2]^a[3]);
                s[i+3]=a[3]^x^xtime(a[3]^a[0]);
            }
        }
        for i in 0..16 { s[i]^=rk[round*16+i]; }
    }
    s
}

pub fn session_key(game_key:&[u8;16], seed:u32)->[u8;16] {
    let mut s=[0u32;4]; let mut t=seed;
    for i in 1..=4 { t^=t>>30; t=t.wrapping_mul(0x6c07_8965).wrapping_add(i); s[(i-1) as usize]=t; }
    let mut random=[0u8;16];
    for i in 0..4 {
        let s0=s[0]; let s3=s[3];
        let mut x=s0^s0.wrapping_shl(11); x^=x>>8; x^=s3; x^=s3>>19;
        s=[s[1],s[2],s3,x]; random[i*4..i*4+4].copy_from_slice(&x.to_le_bytes());
    }
    aes128_encrypt_block(game_key,&random)
}

pub fn iv(network_id: u32, source_mac: [u8;6], nonce: [u8;8]) -> [u8;12] {
    let mut input=Vec::with_capacity(10);
    input.extend_from_slice(&network_id.to_le_bytes());
    input.extend_from_slice(&source_mac);
    let crc=crc32fast::hash(&input).to_be_bytes();
    let mut out=[0u8;12]; out[..3].copy_from_slice(&crc[..3]); out[3]=0; out[4..].copy_from_slice(&nonce); out
}

pub fn decrypt(datagram:&[u8],key:&[u8;16],network_id:u32,source_mac:[u8;6])->anyhow::Result<Vec<u8>> {
    if datagram.len()<HEADER_SIZE || datagram[..4]!=MAGIC || datagram[4]&0x7f!=VERSION { bail!("not a Pia v4 datagram"); }
    if datagram[4]&0x80==0 { return Ok(datagram[HEADER_SIZE..].to_vec()); }
    let nonce_bytes:[u8;8]=datagram[8..16].try_into()?;
    let nonce_bytes=iv(network_id,source_mac,nonce_bytes);
    let key=LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM,key).map_err(|_|anyhow::anyhow!("invalid AES key"))?);
    let nonce=RingNonce::assume_unique_for_key(nonce_bytes);
    let mut sealed=datagram[HEADER_SIZE..].to_vec();
    sealed.extend_from_slice(&datagram[16..32]);
    let plain=key.open_in_place(nonce,Aad::empty(),&mut sealed)
        .map_err(|_|anyhow::anyhow!("Pia AES-GCM authentication failed"))?;
    Ok(plain.to_vec())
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
        let protocol=(proto_port>>24) as u8;
        let mut payload=plain[offset..offset+size].to_vec();
        if fields[0] as u8 & 0x10 != 0 && !payload.is_empty() {
            // ReliableBroadcastProtocol (0x84) leaves its 12-byte transfer prefix clear and
            // deflates only the fragment body. Other v4 protocols deflate the whole payload.
            let prefix=if protocol==0x84 {
                if payload.len()<12 { bail!("short Pia 0x84 fragment prefix"); }
                payload[..12].to_vec()
            } else { Vec::new() };
            let compressed=if protocol==0x84 { &payload[12..] } else { payload.as_slice() };
            let mut decoded=Vec::new();
            flate2::read::ZlibDecoder::new(compressed).take(4*1024*1024).read_to_end(&mut decoded)?;
            if protocol==0x84 {
                payload=prefix;
                payload.extend_from_slice(&decoded);
            } else { payload=decoded; }
        }
        messages.push(Message { flags:fields[0] as u8, protocol,
            port:proto_port&0x00ff_ffff, destination:fields[3], source:fields[4], payload });
        offset=(offset+size+3)&!3;
    }
    Ok(messages)
}

pub fn build_message(payload:&[u8],protocol:u8,port:u32,destination:u64,source:u64,flags:u8)->anyhow::Result<Vec<u8>> {
    if payload.len()>u16::MAX as usize { bail!("Pia v4 message payload exceeds u16 length"); }
    let mut out=Vec::with_capacity(24+payload.len()+3);
    out.push(0x7f); out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(protocol); out.extend_from_slice(&(port & 0x00ff_ffff).to_be_bytes()[1..]);
    out.extend_from_slice(&destination.to_be_bytes());
    out.extend_from_slice(&source.to_be_bytes());
    out.extend_from_slice(payload);
    while out.len()%4!=0 { out.push(0); }
    Ok(out)
}

pub fn encrypt(key:&[u8;16],network_id:u32,source_mac:[u8;6],nonce_bytes:[u8;8],plaintext:&[u8])->anyhow::Result<Vec<u8>> {
    let iv=iv(network_id,source_mac,nonce_bytes);
    let key=LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM,key).map_err(|_|anyhow::anyhow!("invalid AES key"))?);
    let nonce=RingNonce::assume_unique_for_key(iv);
    let mut body=plaintext.to_vec();
    let rem=body.len()%16; if rem!=0 { body.extend(std::iter::repeat(0xff).take(16-rem)); }
    key.seal_in_place_append_tag(nonce,Aad::empty(),&mut body)
        .map_err(|_|anyhow::anyhow!("Pia encryption failed"))?;
    let tag=body.split_off(body.len()-16);
    let mut out=Vec::with_capacity(HEADER_SIZE+body.len());
    out.extend_from_slice(&MAGIC); out.push(0x80|VERSION); out.push(0); out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&nonce_bytes); out.extend_from_slice(&tag); out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aes128_block_matches_fips_197_vector() {
        let key:[u8;16]=[0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f];
        let input:[u8;16]=[0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
        assert_eq!(aes128_encrypt_block(&key,&input),[0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a]);
    }
    #[test]
    fn pia4_gcm_packet_authenticates_and_roundtrips() {
        let key=[0x42u8;16]; let mac=[2,0,192,168,1,2]; let nonce=[1,2,3,4,5,6,7,8];
        let plain=[0x7f,0x09,0,1,0x24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa,0,0,0];
        let packet=encrypt(&key,0x12345678,mac,nonce,&plain).unwrap();
        let decoded=decrypt(&packet,&key,0x12345678,mac).unwrap();
        assert_eq!(&decoded[..plain.len()],&plain);
        let mut bad=packet; bad[16]^=1;
        assert!(decrypt(&bad,&key,0x12345678,mac).is_err());
    }
    #[test]
    fn pia_84_inflates_only_the_fragment_body() {
        use std::io::Write;
        let prefix=[0x12,0,0,0,0,1,0xff,0xff,0,0,0,4];
        let body=b"snapshot fragment";
        let mut encoder=flate2::write::ZlibEncoder::new(Vec::new(),flate2::Compression::default());
        encoder.write_all(body).unwrap();
        let mut payload=prefix.to_vec();
        payload.extend_from_slice(&encoder.finish().unwrap());
        let packet=build_message(&payload,0x84,0,0,0,0x19).unwrap();
        let parsed=parse_messages(&packet).unwrap();
        assert_eq!(&parsed[0].payload[..12],&prefix);
        assert_eq!(&parsed[0].payload[12..],body);
    }

    #[test]
    fn pia4_message_header_decodes_protocol_and_station_ids() {
        let p=build_message(&[1,2,3],0x24,0,0,0,0x09).unwrap();
        let parsed=parse_messages(&p).unwrap();
        assert_eq!(parsed.len(),1); assert_eq!(parsed[0].protocol,0x24);
        assert_eq!(parsed[0].payload,vec![1,2,3]);
    }
}
