//! Test-only QEMU EDU protocol; never a general-purpose DMA driver.
//! Reference: QEMU EDU specification (PCI 1234:11e8).
const ID:usize=0;
const SRC:usize=0x80;
const DST:usize=0x88;
const COUNT:usize=0x90;
const CMD:usize=0x98;
const RUN:u64=1;
const TO_RAM:u64=2;
const BUFFER:u64=0x40000;
pub(crate) const CANARY_BYTES:u64=64;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Address,Identity,Busy,Readback,Timeout}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Direction{LoadSource,StoreDestination}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct CanaryPair{source:u64,destination:u64}
impl CanaryPair{
    /// Caller must independently prove both pages are pinned dedicated
    /// laboratory buffers, never kernel code, page tables or user memory.
    pub(crate) fn new(source:u64,destination:u64)->Result<Self,Error>{
        if source==destination || [source,destination].iter().any(|&p|
            !(0x100000..0x200000).contains(&p) || p&4095!=0){
            return Err(Error::Address);
        }
        Ok(Self{source,destination})
    }
}
pub(crate) trait Registers{
    fn read32(&mut self,offset:usize)->u32;
    fn read64(&mut self,offset:usize)->u64;
    fn write64(&mut self,offset:usize,value:u64);
}
/// Only two fixed 64-byte transfers between dedicated pages and EDU SRAM.
/// A completion proves the command ran, not that IOMMU granted the request.
/// Caller must check canary contents and independent remapper fault evidence.
pub(crate) fn transfer(r:&mut impl Registers,pair:CanaryPair,direction:Direction,budget:u32)
    ->Result<(),Error>{
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(pair.source,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,pair.destination,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Only the single IOVA from the fixed selective translation plan.
pub(crate) fn transfer_selective(r:&mut impl Registers,direction:Direction,budget:u32)
    ->Result<(),Error>{
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(crate::vtd_mapping::IOVA,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,crate::vtd_mapping::IOVA,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Fixed-plan negative probe only. Caller verifies exact fixture identity,
/// pinned page ownership, active translation and independent fault evidence.
pub(crate) fn transfer_probe(r:&mut impl Registers,plan:crate::vtd_mapping::Plan,
    probe:crate::vtd_mapping::Probe,direction:Direction,budget:u32)->Result<(),Error>{
    let address=plan.probe_iova(probe).ok_or(Error::Address)?;
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(address,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,address,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Fixed dual-laboratory peer probe; only the other pinned data frame's
/// numerical address is permitted as the negative-test IOVA.
pub(crate) fn transfer_dual_peer(r:&mut impl Registers,plan:&crate::vtd_mapping::DualPlan,
    requester:usize,direction:Direction,budget:u32)->Result<(),Error>{
    let address=plan.peer_iova(requester).ok_or(Error::Address)?;
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(address,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,address,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
fn transfer_fixed(r:&mut impl Registers,src:u64,dst:u64,dir:u64,budget:u32)
    ->Result<(),Error>{
    if budget==0{return Err(Error::Timeout);}
    if r.read32(ID)!=0x010000ed{return Err(Error::Identity);}
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    r.write64(SRC,src);
    r.write64(DST,dst);
    r.write64(COUNT,CANARY_BYTES);
    if r.read64(SRC)!=src || r.read64(DST)!=dst || r.read64(COUNT)!=CANARY_BYTES{
        return Err(Error::Readback);
    }
    // Never request an interrupt. Require a live RUN witness, not a stale
    // idle command, and then bounded completion with unchanged direction.
    r.write64(CMD,RUN|dir);
    if r.read64(CMD)!=RUN|dir{return Err(Error::Readback);}
    for _ in 0..budget{
        let status=r.read64(CMD);
        if status==dir{
            return if r.read32(ID)==0x010000ed && r.read64(SRC)==src &&
                r.read64(DST)==dst && r.read64(COUNT)==CANARY_BYTES{
                Ok(())
            }else{Err(Error::Readback)};
        }
        if status!=RUN|dir{return Err(Error::Readback);}
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Fake{id:u32,values:[u64;4],writes:Vec<(usize,u64)>,reads:u8,mode:u8}
    impl Fake{fn new()->Self{Self{id:0x010000ed,values:[0;4],writes:Vec::new(),reads:0,mode:0}}}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{assert_eq!(o,ID);self.id}
        fn read64(&mut self,o:usize)->u64{
            let i=(o-SRC)/8;
            if o==CMD && self.values[i]&RUN!=0{
                self.reads+=1;
                if self.mode!=1 && self.reads>=2{self.values[i]&=!RUN;}
            }
            if o==COUNT && self.mode==2{0}else{self.values[i]}
        }
        fn write64(&mut self,o:usize,v:u64){
            self.writes.push((o,v));
            if o==CMD && self.mode==3{return;}
            self.values[(o-SRC)/8]=v;
            if o==CMD{self.reads=0;}
        }
    }
    fn pair()->CanaryPair{CanaryPair::new(0x110000,0x120000).unwrap()}
    #[test]fn fixed_canaries_and_transfer_order(){
        let mut f=Fake::new();
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Ok(()));
        assert_eq!(f.writes,vec![(SRC,0x110000),(DST,BUFFER),(COUNT,64),(CMD,1)]);
        f.writes.clear();
        assert_eq!(transfer(&mut f,pair(),Direction::StoreDestination,3),Ok(()));
        assert_eq!(f.writes,vec![(SRC,BUFFER),(DST,0x120000),(COUNT,64),(CMD,3)]);
    }
    #[test]fn invalid_addresses_or_identity_do_not_issue_dma(){
        for (s,d) in [(0,0x120000),(0x110001,0x120000),(0x110000,0x110000),(0x110000,0x200000)]{
            assert_eq!(CanaryPair::new(s,d),Err(Error::Address));
        }
        let mut f=Fake::new();f.id=0;
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Err(Error::Identity));
        assert!(f.writes.is_empty());
        let mut f=Fake::new();f.values[3]=RUN;
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Err(Error::Busy));
        assert!(f.writes.is_empty());
    }
    #[test]fn timeout_or_ignored_command_never_counts_as_completion(){
        for (mode,err) in [(1,Error::Timeout),(2,Error::Readback),(3,Error::Readback)]{
            let mut f=Fake::new();f.mode=mode;
            assert_eq!(transfer(&mut f,pair(),Direction::StoreDestination,3),Err(err));
            assert_eq!(f.writes.iter().filter(|(o,_)|*o==CMD).count(),if mode==2{0}else{1});
        }
    }
}
