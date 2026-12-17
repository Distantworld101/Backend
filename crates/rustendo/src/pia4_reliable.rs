//! Sword/Shield Pia v4 reliable-window framing (protocols 0x7C, 0x80 and mesh port 1).
//! This is a relay-side receive/ack implementation; game payloads remain end-to-end.
use anyhow::{bail, Context};

pub const HEADER_SIZE:usize=9;
pub const ACK_SIZE:usize=0x260;
pub const MAX_PAYLOAD:usize=0x57f;

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ReliableFrame {
    pub flags:u8,
    pub stream_id:u8,
    pub sequence:u16,
    pub lowest_pending:u16,
    pub destinations:Vec<u64>,
    pub payload:Vec<u8>,
}

impl ReliableFrame {
    pub fn parse(data:&[u8])->anyhow::Result<Self> {
        if data.len()<HEADER_SIZE { bail!("short Pia v4 reliable header"); }
        let flags=data[0];
        let stream_id=data[1];
        let size=u16::from_be_bytes(data[2..4].try_into()?) as usize;
        let sequence=u16::from_be_bytes(data[4..6].try_into()?);
        let lowest_pending=u16::from_be_bytes(data[6..8].try_into()?);
        let count=data[8] as usize;
        if count>=0x20 { bail!("Pia reliable destination count exceeds v4 limit"); }
        // Sequence zero is reserved/invalid for both data and ACK frames. ACKs use
        // u16::MAX, while application data begins at sequence one.
        if sequence==0 { bail!("invalid zero Pia reliable sequence"); }
        let header=HEADER_SIZE.checked_add(count*8).context("reliable header overflow")?;
        if header+size!=data.len() { bail!("Pia reliable payload length mismatch"); }
        if size>MAX_PAYLOAD.saturating_sub(count*8) { bail!("Pia reliable payload exceeds v4 limit"); }
        let mut destinations=Vec::with_capacity(count);
        for chunk in data[HEADER_SIZE..header].chunks_exact(8) {
            destinations.push(u64::from_be_bytes(chunk.try_into()?));
        }
        let mut payload=data[header..].to_vec();
        if flags&0x10!=0 && !payload.is_empty() {
            use std::io::Read;
            let mut decoded=Vec::new();
            flate2::read::ZlibDecoder::new(payload.as_slice())
                .take(0x580).read_to_end(&mut decoded)?;
            if decoded.len()>MAX_PAYLOAD.saturating_sub(count*8) {
                bail!("inflated Pia reliable payload exceeds v4 receive budget");
            }
            payload=decoded;
        }
        Ok(Self{flags,stream_id,sequence,lowest_pending,destinations,payload})
    }

    pub fn is_application_data(&self)->bool { self.flags&0x01!=0 }
}

#[derive(Clone,Debug,Default)]
pub struct ReliableRx {
    stream_id:Option<u8>,
    next_sequence:Option<u16>,
}

impl ReliableRx {
    /// Accepts only the next contiguous sequence. Gaps are left unacked so the sender
    /// retransmits them; duplicates receive the current cumulative acknowledgement.
    pub fn observe(&mut self,frame:&ReliableFrame)->Option<u16> {
        if !frame.is_application_data() || frame.sequence==0 || frame.sequence==u16::MAX {
            return None;
        }
        if self.stream_id.is_some_and(|stream|stream!=frame.stream_id) { return None; }
        if self.next_sequence.is_none() && frame.flags&0x08==0 { return None; }
        self.stream_id.get_or_insert(frame.stream_id);
        let next=self.next_sequence.get_or_insert(frame.sequence);
        if frame.sequence==*next {
            *next=next.wrapping_add(1);
        }
        Some(*next)
    }
}

pub fn build_data_frame(stream_id:u8,sequence:u16,lowest_pending:u16,
                       destinations:&[u64],payload:&[u8],initial:bool)->anyhow::Result<Vec<u8>> {
    if sequence==0 || sequence==u16::MAX { bail!("invalid Pia reliable data sequence"); }
    if destinations.len()>=0x20 { bail!("too many Pia reliable destinations"); }
    if payload.len()>MAX_PAYLOAD.saturating_sub(destinations.len()*8) || payload.len()>u16::MAX as usize {
        bail!("Pia reliable payload too large");
    }
    let mut out=Vec::with_capacity(HEADER_SIZE+destinations.len()*8+payload.len());
    out.push(if initial {0x0f}else{0x07});
    out.push(stream_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&lowest_pending.to_be_bytes());
    out.push(destinations.len() as u8);
    for id in destinations { out.extend_from_slice(&id.to_be_bytes()); }
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn build_ack_frame(stream_id:u8,next_sequence:u16,destination:Option<u64>,
                       station_index:Option<u8>)->Vec<u8> {
    let mut ack=vec![0u8;ACK_SIZE];
    let entry=[stream_id];
    let slots=match station_index {
        Some(_) => 0..8,
        None => 0..32,
    };
    for slot in slots {
        let start=slot*19;
        ack[start]=entry[0];
        ack[start+1..start+3].copy_from_slice(&next_sequence.to_be_bytes());
    }
    let mut out=Vec::with_capacity(HEADER_SIZE+destination.map(|_|8).unwrap_or(0)+ACK_SIZE);
    out.push(0);
    out.push(stream_id);
    out.extend_from_slice(&(ACK_SIZE as u16).to_be_bytes());
    out.extend_from_slice(&u16::MAX.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.push(if destination.is_some(){1}else{0});
    if let Some(id)=destination { out.extend_from_slice(&id.to_be_bytes()); }
    out.extend_from_slice(&ack);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(stream:u8,seq:u16,body:&[u8])->Vec<u8> {
        let mut v=vec![0x0f,stream];
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v.push(0);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn parses_v4_data_and_rejects_bad_lengths() {
        let parsed=ReliableFrame::parse(&data(3,1,b"abc")).unwrap();
        assert_eq!(parsed.stream_id,3);
        assert_eq!(parsed.sequence,1);
        assert_eq!(parsed.payload,b"abc");
        assert!(ReliableFrame::parse(&[0;9]).is_err());
    }

    #[test]
    fn cumulative_ack_waits_for_gaps_and_reacks_duplicates() {
        let mut rx=ReliableRx::default();
        let one=ReliableFrame::parse(&data(2,1,b"a")).unwrap();
        let three=ReliableFrame::parse(&data(2,3,b"c")).unwrap();
        let two=ReliableFrame::parse(&data(2,2,b"b")).unwrap();
        assert_eq!(rx.observe(&one),Some(2));
        assert_eq!(rx.observe(&three),Some(2));
        assert_eq!(rx.observe(&two),Some(3));
        assert_eq!(rx.observe(&three),Some(4));
        let wrong_stream=ReliableFrame::parse(&data(9,4,b"d")).unwrap();
        assert_eq!(rx.observe(&wrong_stream),None);
    }

    #[test]
    fn builds_retail_shaped_first_data_message() {
        let frame=build_data_frame(0,1,1,&[],&[0x61,0,0,0,0x0a,0],true).unwrap();
        assert_eq!(frame,vec![0x0f,0,0,6,0,1,0,1,0,0x61,0,0,0,0x0a,0]);
        assert!(build_data_frame(0,0,1,&[],b"x",true).is_err());
        assert!(build_data_frame(0,u16::MAX,1,&[],b"x",true).is_err());
    }

    #[test]
    fn ack_payload_has_exact_v4_shape_and_broadcast_station_slots() {
        let ack=build_ack_frame(7,9,Some(0x1122334455667788),Some(2));
        assert_eq!(ack.len(),9+8+ACK_SIZE);
        assert_eq!(ack[0],0);
        assert_eq!(u16::from_be_bytes([ack[2],ack[3]]) as usize,ACK_SIZE);
        assert_eq!(u16::from_be_bytes([ack[4],ack[5]]),u16::MAX);
        assert_eq!(ack[8],1);
        for index in 0..8 {
            let slot=9+8+index*19;
            assert_eq!(ack[slot],7);
            assert_eq!(u16::from_be_bytes([ack[slot+1],ack[slot+2]]),9);
        }
        assert_eq!(ack[9+8+8*19],0);
    }
}
