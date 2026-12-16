//! Pia v4 ReliableBroadcastProtocol (0x84), used for Sword/Shield 3456-byte player snapshots.
use anyhow::bail;
use std::collections::{BTreeMap,BTreeSet};

pub const PROTOCOL:u8=0x84;
pub const HEADER_SIZE:usize=8;
pub const PREFIX_SIZE:usize=12;
pub const CONTROL_SIZE:usize=20;
pub const ACK_SIZE:usize=20;
pub const KIND_CONTROL:u8=0x11;
pub const KIND_DATA:u8=0x12;
pub const KIND_ACK:u8=0x21;
pub const KIND_DONE:u8=0x19;
pub const KIND_DONE_ACK:u8=0x28;
pub const NO_PEER_SEQUENCE:u16=0xffff;
pub const DEFAULT_CHUNK_SIZE:usize=1404;

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Packet {
    Control{sequence:u16,peer_sequence:u16,total:usize,chunk_size:usize,unknown:u16},
    Data{sequence:u16,peer_sequence:u16,index:u32,body:Vec<u8>},
    Ack{sequence:u16,peer_sequence:u16,base:u32,mask:u64},
    Done{sequence:u16,peer_sequence:u16},
    DoneAck{sequence:u16,peer_sequence:u16},
}

fn header(kind:u8,sequence:u16,peer_sequence:u16)->Vec<u8>{
    let mut out=vec![kind,0,0,0];
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&peer_sequence.to_be_bytes());
    out
}

pub fn parse(data:&[u8])->anyhow::Result<Packet>{
    if data.len()<HEADER_SIZE { bail!("short Pia 0x84 header"); }
    if data[1..4]!=[0,0,0] { bail!("invalid Pia 0x84 reserved header bytes"); }
    let sequence=u16::from_be_bytes(data[4..6].try_into()?);
    let peer_sequence=u16::from_be_bytes(data[6..8].try_into()?);
    match data[0] {
        KIND_CONTROL=>{
            if data.len()<CONTROL_SIZE { bail!("short Pia 0x84 control message"); }
            if data[16..20]!=[0,0,0,0] { bail!("invalid Pia 0x84 control padding"); }
            Ok(Packet::Control{sequence,peer_sequence,
                total:u32::from_be_bytes(data[8..12].try_into()?) as usize,
                chunk_size:u16::from_be_bytes(data[12..14].try_into()?) as usize,
                unknown:u16::from_be_bytes(data[14..16].try_into()?)})
        }
        KIND_DATA=>{
            if data.len()<PREFIX_SIZE { bail!("short Pia 0x84 data prefix"); }
            Ok(Packet::Data{sequence,peer_sequence,
                index:u32::from_be_bytes(data[8..12].try_into()?),
                body:data[12..].to_vec()})
        }
        KIND_ACK=>{
            if data.len()<ACK_SIZE { bail!("short Pia 0x84 acknowledgement"); }
            Ok(Packet::Ack{sequence,peer_sequence,
                base:u32::from_be_bytes(data[8..12].try_into()?),
                mask:u64::from_be_bytes(data[12..20].try_into()?)})
        }
        KIND_DONE=>Ok(Packet::Done{sequence,peer_sequence}),
        KIND_DONE_ACK=>Ok(Packet::DoneAck{sequence,peer_sequence}),
        kind=>bail!("unknown Pia 0x84 kind {kind:#04x}"),
    }
}

pub fn build_control(sequence:u16,total:usize,chunk_size:usize,peer_sequence:u16)->anyhow::Result<Vec<u8>>{
    if total>u32::MAX as usize || chunk_size>u16::MAX as usize { bail!("Pia 0x84 transfer too large"); }
    let mut out=header(KIND_CONTROL,sequence,peer_sequence);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(chunk_size as u16).to_be_bytes());
    out.extend_from_slice(&5u16.to_be_bytes());
    out.extend_from_slice(&[0;4]);
    Ok(out)
}

fn deflate(body:&[u8])->anyhow::Result<(Vec<u8>,bool)>{
    use std::io::Write;
    let mut encoder=flate2::write::ZlibEncoder::new(Vec::new(),flate2::Compression::new(5));
    encoder.write_all(body)?;
    let packed=encoder.finish()?;
    if packed.len()<body.len(){Ok((packed,true))}else{Ok((body.to_vec(),false))}
}

pub fn build_fragment(sequence:u16,index:u32,body:&[u8],peer_sequence:u16,compress:bool)->anyhow::Result<(Vec<u8>,bool)>{
    let (packed,compressed)=if compress {deflate(body)?} else {(body.to_vec(),false)};
    let mut out=header(KIND_DATA,sequence,peer_sequence);
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&packed);
    Ok((out,compressed))
}

pub fn build_ack(sequence:u16,base:u32,mask:u64,peer_sequence:u16)->Vec<u8>{
    let mut out=header(KIND_ACK,sequence,peer_sequence);
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&mask.to_be_bytes());
    out
}
pub fn build_done(sequence:u16,peer_sequence:u16)->Vec<u8>{header(KIND_DONE,sequence,peer_sequence)}
pub fn build_done_ack(sequence:u16,peer_sequence:u16)->Vec<u8>{header(KIND_DONE_ACK,sequence,peer_sequence)}

fn ack_fields(indexes:&BTreeSet<u32>)->(u32,u64){
    let mut base=0u32;
    while indexes.contains(&base){base=base.wrapping_add(1);}
    let mut mask=0u64;
    for index in indexes {
        if *index>base && *index-base<=64 { mask|=1u64<<(*index-base-1); }
    }
    (base,mask)
}

#[derive(Clone,Debug,Default)]
pub struct Receiver{
    indexes:BTreeSet<u32>,
    total:Option<usize>,
    chunk_size:Option<usize>,
    sequence:u16,
    peer_sequence:u16,
    fragments:BTreeMap<u32,Vec<u8>>,
}
impl Receiver{
    pub fn feed(&mut self,data:&[u8])->anyhow::Result<Vec<Vec<u8>>>{
        let packet=parse(data)?;
        match packet {
            Packet::Control{sequence,total,chunk_size,..}=>{
                self.peer_sequence=sequence;
                if self.total!=Some(total) || self.chunk_size!=Some(chunk_size) {
                    self.indexes.clear(); self.fragments.clear();
                }
                self.total=Some(total); self.chunk_size=Some(chunk_size);
                Ok(Vec::new())
            }
            Packet::Data{sequence,index,body,..}=>{
                self.peer_sequence=sequence;
                self.indexes.insert(index);
                self.fragments.insert(index,body);
                let (base,mask)=ack_fields(&self.indexes);
                let ack=build_ack(self.next(),base,mask,self.peer_sequence);
                Ok(vec![ack])
            }
            Packet::Done{sequence,..}=>{
                self.peer_sequence=sequence;
                Ok(vec![build_done_ack(self.next(),self.peer_sequence)])
            }
            Packet::Ack{..}|Packet::DoneAck{..}=>Ok(Vec::new()),
        }
    }
    fn next(&mut self)->u16{let n=self.sequence;self.sequence=self.sequence.wrapping_add(1);n}
    pub fn complete(&self)->bool{
        let (Some(total),Some(chunk))=(self.total,self.chunk_size) else{return false};
        if chunk==0{return false;}
        let count=total.div_ceil(chunk);
        (0..count as u32).all(|i|self.indexes.contains(&i))
    }
    pub fn payload(&self)->Option<Vec<u8>>{
        if !self.complete(){return None;}
        let total=self.total?;
        let mut out=Vec::with_capacity(total);
        for body in self.fragments.values(){out.extend_from_slice(body);}
        out.truncate(total);
        Some(out)
    }
}

#[derive(Clone,Debug)]
struct Fragment{payload:Vec<u8>,compressed:bool}

#[derive(Clone,Debug)]
pub struct Sender{
    sequence:u16,
    peer_sequence:u16,
    chunk_size:usize,
    total:usize,
    fragments:Vec<Fragment>,
    acked:BTreeSet<u32>,
    done_acked:bool,
    order:usize,
}
impl Sender{
    pub fn new(payload:&[u8],chunk_size:usize)->anyhow::Result<(Self,Vec<u8>)>{
        if chunk_size==0 || chunk_size>u16::MAX as usize {bail!("invalid Pia 0x84 chunk size");}
        let chunks:Vec<&[u8]>=payload.chunks(chunk_size).collect();
        let mut sender=Self{sequence:0,peer_sequence:NO_PEER_SEQUENCE,chunk_size,total:payload.len(),
            fragments:Vec::new(),acked:BTreeSet::new(),done_acked:false,order:0};
        let control=build_control(sender.next(),payload.len(),chunk_size,sender.peer_sequence)?;
        for (index,chunk) in chunks.iter().enumerate(){
            let (data,compressed)=build_fragment(sender.next(),index as u32,chunk,sender.peer_sequence,
                index+1==chunks.len())?;
            sender.fragments.push(Fragment{payload:data,compressed});
        }
        Ok((sender,control))
    }
    fn next(&mut self)->u16{let n=self.sequence;self.sequence=self.sequence.wrapping_add(1);n}
    pub fn observe(&mut self,data:&[u8])->anyhow::Result<()>{
        match parse(data)?{
            Packet::Ack{sequence,base,mask,..}=>{
                self.peer_sequence=sequence;
                for index in 0..base.min(self.fragments.len() as u32) {self.acked.insert(index);}
                for bit in 0..64 {let index=base+1+bit;if index<self.fragments.len() as u32 && mask&(1u64<<bit)!=0{self.acked.insert(index);}}
            }
            Packet::DoneAck{sequence,..}=>{self.peer_sequence=sequence;self.done_acked=true;}
            Packet::Control{sequence,..}|Packet::Data{sequence,..}|Packet::Done{sequence,..}=>self.peer_sequence=sequence,
        }
        Ok(())
    }
    pub fn next_packet(&mut self)->anyhow::Result<Option<(Vec<u8>,bool)>>{
        if self.done_acked{return Ok(None);}
        if self.acked.len()<self.fragments.len(){
            self.order+=1;
            if self.order%2==1 {
                return Ok(Some((build_control(self.next(),self.total,self.chunk_size,self.peer_sequence)?,false)));
            }
            let pending:Vec<usize>=(0..self.fragments.len()).filter(|i|!self.acked.contains(&(*i as u32))).collect();
            if pending.is_empty(){return Ok(None);}
            let index=pending[(self.order/2-1)%pending.len()];
            let fragment=&self.fragments[index];
            return Ok(Some((fragment.payload.clone(),fragment.compressed)));
        }
        Ok(Some((build_done(self.next(),self.peer_sequence),false)))
    }
    pub fn done_acked(&self)->bool{self.done_acked}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn receiver_reassembles_and_acks_out_of_order(){
        let mut receiver=Receiver::default();
        let control=build_control(0,6,3,NO_PEER_SEQUENCE).unwrap();
        assert!(receiver.feed(&control).unwrap().is_empty());
        let (second,_)=build_fragment(2,1,b"def",0,false).unwrap();
        let ack=receiver.feed(&second).unwrap();
        match parse(&ack[0]).unwrap(){Packet::Ack{base,mask,..}=>{assert_eq!(base,0);assert_eq!(mask,1);},_=>panic!("not ack")}
        let (first,_)=build_fragment(1,0,b"abc",0,false).unwrap();
        receiver.feed(&first).unwrap();
        assert_eq!(receiver.payload().unwrap(),b"abcdef");
        let done=build_done(3,0);
        let response=receiver.feed(&done).unwrap();
        assert!(matches!(parse(&response[0]).unwrap(),Packet::DoneAck{..}));
    }
    #[test]
    fn sender_retries_control_then_fragments_and_waits_for_done_ack(){
        let (mut sender,control)=Sender::new(&vec![7;3000],1404).unwrap();
        assert!(matches!(parse(&control).unwrap(),Packet::Control{total:3000,..}));
        assert!(sender.next_packet().unwrap().is_some());
        sender.observe(&build_ack(1,3,0,0)).unwrap();
        let done=sender.next_packet().unwrap().unwrap().0;
        assert!(matches!(parse(&done).unwrap(),Packet::Done{..}));
        sender.observe(&build_done_ack(2,1)).unwrap();
        assert!(sender.next_packet().unwrap().is_none());
    }
}
