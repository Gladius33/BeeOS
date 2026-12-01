//! G05A.3a: legacy VT-d root/context table construction and SRTP witness.
//! The fixed Q35 lab has no device assignments. Translation remains disabled.
//! A root pointer acknowledged by hardware is not a DMA isolation guarantee.
pub(crate) const PAGE:u64=4096;
const ROOT_ADDR:usize=0x20;
const GCMD:usize=0x18;
const GSTS:usize=0x1c;
const SRTP:u32=1<<30;
const RTPS:u32=1<<30;
const ACTIVE:u32=(1<<31)|(1<<26)|(1<<25);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error { Address, State, Readback, Timeout }
#[repr(C,align(4096))]
pub(crate) struct Table(pub(crate) [u64;512]);
impl Table {
    pub(crate) const fn zero()->Self{Self([0;512])}
}
// The caller has sole ownership of two reserved physical kernel pages.
// Bus 0 points to a context table with every context absent; all other
// root entries are absent. No device can obtain a mapping from these bytes.
pub(crate) fn context_pointer(root:u64,context:u64)->Result<u64,Error>{
    if root==context || [root,context].iter().any(|&a|
        a%PAGE!=0 || !(0x100000..0x200000).contains(&a)){
        return Err(Error::Address);
    }
    Ok(context|1)
}
pub(crate) fn expected_word(index:usize,context_pointer:u64)->u64 {
    if index==0 {context_pointer}else{0}
}
pub(crate) trait Registers {
    fn read32(&mut self,offset:usize)->u32;
    fn read64(&mut self,offset:usize)->u64;
    fn write32(&mut self,offset:usize,value:u32);
    fn write64(&mut self,offset:usize,value:u64);
}
// Trusted caller has verified the Q35 profile, published the pinned tables,
// flushed CPU caches, and installed a private UC MMIO mapping. Never set TE.
// A failure leaves the pages pinned forever; no retry or reclamation here.
pub(crate) fn install(regs:&mut impl Registers,root:u64,budget:u32)->Result<(),Error>{
    if root%PAGE!=0 || !(0x100000..0x200000).contains(&root) {return Err(Error::Address);}
    // Require initial RTPS clear so an old acknowledgement cannot count.
    if regs.read32(GSTS)!=0 || budget==0 {return Err(Error::State);}
    regs.write64(ROOT_ADDR,root);
    if regs.read64(ROOT_ADDR)!=root {return Err(Error::Readback);}
    regs.write32(GCMD,SRTP);
    for _ in 0..budget {
        let s=regs.read32(GSTS);
        if s&ACTIVE!=0 || s==u32::MAX {return Err(Error::State);}
        if s&RTPS!=0 {
            return if regs.read64(ROOT_ADDR)==root {Ok(())}else{Err(Error::Readback)};
        }
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Fake{status:u32,root:u64,ack:bool,bad_read:bool,writes:u8,command:u32}
    impl Fake{fn new()->Self{Self{status:0,root:0,ack:true,bad_read:false,writes:0,command:0}}}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{assert_eq!(o,GSTS);self.status}
        fn read64(&mut self,o:usize)->u64{assert_eq!(o,ROOT_ADDR);if self.bad_read{0}else{self.root}}
        fn write32(&mut self,o:usize,v:u32){assert_eq!(o,GCMD);self.writes+=1;self.command=v;if self.ack{self.status|=RTPS;}}
        fn write64(&mut self,o:usize,v:u64){assert_eq!(o,ROOT_ADDR);self.writes+=1;self.root=v;}
    }
    #[test] fn exact_legacy_table_layout(){
        assert_eq!(core::mem::size_of::<Table>(),4096);
        assert_eq!(core::mem::align_of::<Table>(),4096);
        let mut t=Table::zero();let ctx=Table::zero();
        let pointer=context_pointer(0x110000,0x120000).unwrap();
        for (i,w) in t.0.iter_mut().enumerate(){*w=expected_word(i,pointer);}
        assert_eq!(t.0[0],0x120001);assert!(t.0[1..].iter().all(|&w|w==0));
        assert!(ctx.0.iter().all(|&w|w==0));
    }
    #[test] fn reject_bad_addresses(){
        for (r,c) in [(0,0x120000),(0x110001,0x120000),(0x110000,0x110000),
            (0x110000,0x200000),(0x110000,0x120001)]{assert_eq!(context_pointer(r,c),Err(Error::Address));}
        let mut f=Fake::new();assert_eq!(install(&mut f,0,3),Err(Error::Address));assert_eq!(f.writes,0);
    }
    #[test] fn root_install_never_enables_translation(){
        let mut f=Fake::new();assert_eq!(install(&mut f,0x110000,3),Ok(()));
        assert_eq!(f.writes,2);assert_eq!(f.command,SRTP);assert_eq!(f.status,RTPS);
    }
    #[test] fn active_or_stale_ack_denies_before_writes(){
        for status in [RTPS,1<<31,1<<26,1<<25,u32::MAX]{
            let mut f=Fake::new();f.status=status;
            assert_eq!(install(&mut f,0x110000,3),Err(Error::State));assert_eq!(f.writes,0);
        }
    }
    #[test] fn timeout_and_bad_readback(){
        let mut f=Fake::new();f.ack=false;assert_eq!(install(&mut f,0x110000,2),Err(Error::Timeout));
        assert_eq!(f.command,SRTP);
        let mut f=Fake::new();f.bad_read=true;
        assert_eq!(install(&mut f,0x110000,2),Err(Error::Readback));assert_eq!(f.writes,1);
        let mut f=Fake::new();assert_eq!(install(&mut f,0x110000,0),Err(Error::State));assert_eq!(f.writes,0);
    }
}
