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
// Intel VT-d legacy register interface: CCMD, IOTLB, CAP.DRD/DWD,
// ECAP.IRO and GSTS. No queued invalidation or device-TLB support here.
const CCMD:usize=0x28;
const BUSY:u64=1<<63;
const CC_GLOBAL:u64=1<<61;
const CC_ACTUAL:u64=3<<59;
const IO_GLOBAL:u64=1<<60;
const IO_ACTUAL:u64=3<<57;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum InvalidateError{Profile,State,Busy,Timeout,Granularity}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct InvalidationWitness{
    pub read_drain_requested:bool,pub write_drain_requested:bool,
}
/// Sole-owner register protocol for an installed deny-all root, with TE off.
/// No claim about endpoint caches, peer-to-peer or physical routing.
/// Caller must keep tables pinned and abort on ANY uncertain completion.
pub(crate) fn invalidate_global(regs:&mut impl Registers,root:u64,budget:u32)
    ->Result<InvalidationWitness,InvalidateError>{
    // Preserve the original pre-activation contract.
    invalidate_owned(regs,root,budget,RTPS)
}
/// Fixed laboratory sole-owner path. The caller must independently verify
/// the installed root, quiescent requesters and pinned published tables.
/// Never changes GCMD or translation state; any error requires quarantine.
#[allow(dead_code)]
pub(crate) fn invalidate_active_lab(regs:&mut impl Registers,root:u64,budget:u32)
    ->Result<InvalidationWitness,InvalidateError>{
    invalidate_owned(regs,root,budget,RTPS|TES)
}
fn invalidate_owned(regs:&mut impl Registers,root:u64,budget:u32,expected_status:u32)
    ->Result<InvalidationWitness,InvalidateError>{
    let ver=regs.read32(0);
    let cap=regs.read64(8);
    let ecap=regs.read64(16);
    let status=regs.read32(GSTS);
    if status!=expected_status || budget==0{return Err(InvalidateError::State);}
    let decoded=crate::vtd::decode(crate::vtd::Registers{version:ver,cap,ecap,status:RTPS})
        .map_err(|_|InvalidateError::Profile)?;
    if root%PAGE!=0 || !(0x100000..0x200000).contains(&root) ||
        status!=expected_status || regs.read64(ROOT_ADDR)!=root || budget==0{
        return Err(InvalidateError::State);
    }
    let io=usize::from(decoded.iotlb_offset)+8;
    if regs.read64(CCMD)&BUSY!=0 || regs.read64(io)&BUSY!=0{
        return Err(InvalidateError::Busy);
    }
    let wait=|regs:&mut _,offset:usize,mask:u64,expected:u64|->Result<(),InvalidateError>{
        for _ in 0..budget{
            let value: u64=Registers::read64(regs,offset);
            if value==u64::MAX{return Err(InvalidateError::State);}
            if value&BUSY==0{
                return if value&mask==expected{Ok(())}else{Err(InvalidateError::Granularity)};
            }
            core::hint::spin_loop();
        }
        Err(InvalidateError::Timeout)
    };
    regs.write64(CCMD,BUSY|CC_GLOBAL);
    wait(regs,CCMD,CC_ACTUAL,1<<59)?;
    if regs.read32(GSTS)!=expected_status || regs.read64(ROOT_ADDR)!=root ||
        regs.read64(io)&BUSY!=0{return Err(InvalidateError::State);}
    let read=cap&(1<<55)!=0;
    let write=cap&(1<<54)!=0;
    regs.write64(io,BUSY|IO_GLOBAL|(u64::from(read)<<49)|(u64::from(write)<<48));
    wait(regs,io,IO_ACTUAL,1<<57)?;
    if regs.read32(GSTS)!=expected_status || regs.read64(ROOT_ADDR)!=root{
        return Err(InvalidateError::State);
    }
    Ok(InvalidationWitness{read_drain_requested:read,write_drain_requested:write})
}
// Translation enable is deliberately not wired into the guest yet.
// The future sole-owner caller must prove a fixed covered laboratory profile,
// independently read back pinned deny-all tables and never retry after an
// uncertain TE request. This protocol does not authorize any device.
const TE:u32=1<<31;
const TES:u32=1<<31;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ActivationError{Coverage,Tables,State,Invalidate(InvalidateError),Timeout}
pub(crate) fn activate_deny_all(regs:&mut impl Registers,root:u64,budget:u32,
    declared_coverage:bool,mut verify_tables:impl FnMut()->bool)
    ->Result<InvalidationWitness,ActivationError>{
    if !declared_coverage{return Err(ActivationError::Coverage);}
    if !verify_tables(){return Err(ActivationError::Tables);}
    let witness=invalidate_global(regs,root,budget).map_err(ActivationError::Invalidate)?;
    if !verify_tables(){return Err(ActivationError::Tables);}
    if regs.read32(GSTS)!=RTPS || regs.read64(ROOT_ADDR)!=root{
        return Err(ActivationError::State);
    }
    // Never echo one-shot SRTP or unrelated status bits into GCMD.
    regs.write32(GCMD,TE);
    for _ in 0..budget{
        let status=regs.read32(GSTS);
        if status==RTPS|TES{
            if regs.read64(ROOT_ADDR)!=root{return Err(ActivationError::State);}
            if !verify_tables(){return Err(ActivationError::Tables);}
            return Ok(witness);
        }
        if status!=RTPS{return Err(ActivationError::State);}
        core::hint::spin_loop();
    }
    // Never clear TE, retry or reclaim tables here; caller must quarantine.
    Err(ActivationError::Timeout)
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
    struct InvFake{status:u32,root:u64,cap:u64,cc:u64,io:u64,fail:u8,writes:Vec<(usize,u64)>,te_writes:u8}
    impl InvFake{
        fn new()->Self{Self{status:RTPS,root:0x110000,
            cap:2|(6<<8)|(47<<16)|(0x22<<24)|(3<<40)|(3<<54),
            cc:0,io:0,fail:0,writes:Vec::new(),te_writes:0}}
    }
    impl Registers for InvFake{
        fn read32(&mut self,o:usize)->u32{match o{0=>0x10,GSTS=>self.status,_=>panic!()}}
        fn read64(&mut self,o:usize)->u64{match o{8=>self.cap,16=>0xf<<8,ROOT_ADDR=>self.root,
            CCMD=>self.cc,0xf8=>self.io,_=>panic!()}}
        fn write32(&mut self,o:usize,v:u32){assert_eq!((o,v),(GCMD,TE));self.te_writes+=1;
            if self.fail!=5{self.status|=TES;}if self.fail==6{self.status|=1<<26;}}

        fn write64(&mut self,o:usize,v:u64){
            self.writes.push((o,v));
            match o{
                CCMD=>self.cc=match self.fail{1=>BUSY,2=>0,_=>1<<59},
                0xf8=>self.io=match self.fail{3=>BUSY,4=>0,_=>1<<57},
                _=>panic!()
            }
        }
    }
    #[test]fn global_invalidation_orders_context_before_iotlb(){
        let mut f=InvFake::new();
        assert_eq!(invalidate_global(&mut f,0x110000,3),
            Ok(InvalidationWitness{read_drain_requested:true,write_drain_requested:true}));
        assert_eq!(f.writes,vec![(CCMD,BUSY|CC_GLOBAL),(0xf8,BUSY|IO_GLOBAL|(3<<48))]);
        let mut f=InvFake::new();f.cap&=!(3<<54);
        assert_eq!(invalidate_global(&mut f,0x110000,3),
            Ok(InvalidationWitness{read_drain_requested:false,write_drain_requested:false}));
        assert_eq!(f.writes[1].1,BUSY|IO_GLOBAL);
    }
    #[test]fn global_invalidation_refuses_active_or_busy(){
        for mode in 0..5{
            let mut f=InvFake::new();
            match mode{0=>f.status|=1<<31,1=>f.cc=BUSY,2=>f.io=BUSY,3=>f.root=0,4=>f.status=0,_=>unreachable!()}
            assert!(invalidate_global(&mut f,0x110000,3).is_err());
            assert!(f.writes.is_empty());
        }
    }
    #[test]fn global_invalidation_fails_closed_on_timeout_or_wrong_granularity(){
        for mode in 1..=4{
            let mut f=InvFake::new();f.fail=mode;
            let expected=if mode%2==1{InvalidateError::Timeout}else{InvalidateError::Granularity};
            assert_eq!(invalidate_global(&mut f,0x110000,3),Err(expected));
            assert_eq!(f.writes.len(),if mode<=2{1}else{2});
        }
    }
    #[test]fn active_invalidation_never_toggles_translation(){
        let mut f=InvFake::new();f.status=RTPS|TES;
        assert!(invalidate_active_lab(&mut f,0x110000,3).is_ok());
        assert_eq!(f.status,RTPS|TES);assert_eq!(f.te_writes,0);
        assert_eq!(f.writes,vec![(CCMD,BUSY|CC_GLOBAL),(0xf8,BUSY|IO_GLOBAL|(3<<48))]);
    }
    #[test]fn active_invalidation_rejects_foreign_state_and_busy(){
        for mode in 0..6{
            let mut f=InvFake::new();f.status=RTPS|TES;
            match mode{0=>f.status=RTPS,1=>f.status|=1<<26,2=>f.status|=1<<25,
                3=>f.root=0,4=>f.cc=BUSY,5=>f.io=BUSY,_=>unreachable!()}
            assert!(invalidate_active_lab(&mut f,0x110000,3).is_err());
            assert!(f.writes.is_empty());assert_eq!(f.te_writes,0);
        }
    }
    #[test]fn active_invalidation_requires_both_acknowledgements(){
        for mode in 1..=4{
            let mut f=InvFake::new();f.status=RTPS|TES;f.fail=mode;
            let expected=if mode%2==1{InvalidateError::Timeout}else{InvalidateError::Granularity};
            assert_eq!(invalidate_active_lab(&mut f,0x110000,3),Err(expected));
            assert_eq!(f.writes.len(),if mode<=2{1}else{2});
            assert_eq!(f.te_writes,0);assert_eq!(f.status,RTPS|TES);
        }
    }
    #[test]fn deny_all_enable_requires_coverage_and_table_checks(){
        let mut f=InvFake::new();
        assert_eq!(activate_deny_all(&mut f,0x110000,3,false,||panic!()),Err(ActivationError::Coverage));
        assert_eq!(activate_deny_all(&mut f,0x110000,3,true,||false),Err(ActivationError::Tables));
        assert!(f.writes.is_empty());assert_eq!(f.te_writes,0);
        let mut calls=0;
        assert_eq!(activate_deny_all(&mut f,0x110000,3,true,||{calls+=1;calls==1}),Err(ActivationError::Tables));
        assert_eq!(f.te_writes,0);
    }
    #[test]fn deny_all_enable_requires_ack_and_rechecks_tables(){
        let mut f=InvFake::new();let mut calls=0;
        assert!(activate_deny_all(&mut f,0x110000,3,true,||{calls+=1;true}).is_ok());
        assert_eq!((f.status,f.te_writes,calls),(RTPS|TES,1,3));
        assert_eq!(f.writes.len(),2);
        let mut f=InvFake::new();let mut calls=0;
        assert_eq!(activate_deny_all(&mut f,0x110000,3,true,||{calls+=1;calls<3}),Err(ActivationError::Tables));
        assert_eq!(f.te_writes,1);
    }
    #[test]fn deny_all_enable_timeout_or_foreign_state_never_retries(){
        for mode in [5,6]{
            let mut f=InvFake::new();f.fail=mode;
            let expected=if mode==5{ActivationError::Timeout}else{ActivationError::State};
            assert_eq!(activate_deny_all(&mut f,0x110000,3,true,||true),Err(expected));
            assert_eq!(f.te_writes,1);
        }
        let mut f=InvFake::new();f.fail=1;
        assert_eq!(activate_deny_all(&mut f,0x110000,3,true,||true),Err(ActivationError::Invalidate(InvalidateError::Timeout)));
        assert_eq!(f.te_writes,0);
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

// G05A.6d.6 — Intel VT-d queued invalidation / IEC and wait completion
// protocol, abstract backend. M owns the queue and a pinned coherent
// status DWORD; no endpoint may write it. The backend must publish an
// IEC global descriptor followed by a status-write wait descriptor,
// with correct release/acquire ordering and validated hardware state.
// No live QI programming or DMA/interrupt authorization in this model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum IecError { Budget, State, Backend, Stale, Timeout, Exhausted }
#[allow(dead_code)]
pub(crate) trait IecBackend {
    fn owned_and_healthy(&mut self) -> bool;
    fn completion(&mut self) -> Option<u32>;
    fn clear_completion(&mut self) -> bool;
    fn submit_global_and_wait(&mut self, nonce: u32) -> bool;
}
#[allow(dead_code)]
pub(crate) struct IecProtocol { sequence: u32, quarantined: bool }

#[allow(dead_code)]
impl IecProtocol {
    pub(crate) const fn new() -> Self { Self { sequence: 0, quarantined: false } }
    pub(crate) fn quarantined(&self) -> bool { self.quarantined }
    pub(crate) fn invalidate(&mut self, backend: &mut impl IecBackend, budget: u32)
        -> Result<(), IecError>
    {
        if self.quarantined { return Err(IecError::State); }
        if !(1..=1_000_000).contains(&budget) { return Err(IecError::Budget); }
        let outcome = self.run(backend,budget);
        // Any uncertainty after entering the protocol retires the queue
        // and its completion memory. No retry or slot reuse is permitted.
        if outcome.is_err() { self.quarantined = true; }
        outcome
    }
    fn run(&mut self, b: &mut impl IecBackend, budget: u32) -> Result<(),IecError> {
        let nonce=self.sequence.checked_add(1).ok_or(IecError::Exhausted)?;
        // A previous completed operation may leave its exact value. No
        // unexpected value is silently erased or accepted as fresh.
        if !b.owned_and_healthy() { return Err(IecError::State); }
        match b.completion() {
            Some(0)=>{},
            Some(v) if self.sequence!=0 && v==self.sequence=>{},
            Some(_)=>return Err(IecError::Stale),
            None=>return Err(IecError::Backend),
        }
        if !b.clear_completion() || b.completion()!=Some(0) {
            return Err(IecError::Backend);
        }
        if !b.owned_and_healthy() { return Err(IecError::State); }
        self.sequence=nonce;
        if !b.submit_global_and_wait(nonce) { return Err(IecError::Backend); }
        for _ in 0..budget {
            if !b.owned_and_healthy() { return Err(IecError::State); }
            match b.completion() {
                Some(0)=>core::hint::spin_loop(),
                Some(v) if v==nonce=>{
                    return if b.owned_and_healthy() { Ok(()) } else { Err(IecError::State) };
                },
                Some(_)=>return Err(IecError::Stale),
                None=>return Err(IecError::Backend),
            }
        }
        Err(IecError::Timeout)
    }
}
#[cfg(test)]
mod iec_protocol_tests {
    use super::*;
    struct Mock { status:u32, nonce:u32, delay:u32, reads:u32, submitted:u32,
        healthy:bool, clear:bool, submit:bool, wrong:bool }
    impl Mock {
        fn new()->Self { Self {status:0,nonce:0,delay:1,reads:0,submitted:0,
            healthy:true,clear:true,submit:true,wrong:false} }
    }
    impl IecBackend for Mock {
        fn owned_and_healthy(&mut self)->bool { self.healthy }
        fn completion(&mut self)->Option<u32> {
            if self.nonce!=0 && self.status==0 {
                self.reads+=1;
                if self.reads>=self.delay {
                    self.status=if self.wrong { self.nonce.wrapping_add(1) } else { self.nonce };
                }
            }
            Some(self.status)
        }
        fn clear_completion(&mut self)->bool {
            if !self.clear {return false;}
            self.status=0;self.nonce=0;self.reads=0;true
        }
        fn submit_global_and_wait(&mut self,nonce:u32)->bool {
            self.submitted+=1;self.nonce=nonce;self.submit
        }
    }
    #[test]
    fn fresh_sequence_and_bounded_completion() {
        let mut p=IecProtocol::new();let mut b=Mock::new();b.delay=3;
        assert_eq!(p.invalidate(&mut b,3),Ok(()));assert_eq!(b.status,1);
        assert_eq!(p.invalidate(&mut b,3),Ok(()));assert_eq!(b.status,2);
        assert_eq!(b.submitted,2);assert!(!p.quarantined());
    }
    #[test]
    fn timeout_quarantines_even_if_late_completion_arrives() {
        let mut p=IecProtocol::new();let mut b=Mock::new();b.delay=4;
        assert_eq!(p.invalidate(&mut b,3),Err(IecError::Timeout));
        assert_eq!(b.reads,3);assert!(p.quarantined());
        b.status=1;assert_eq!(p.invalidate(&mut b,5),Err(IecError::State));
        assert_eq!(b.submitted,1);
    }
    #[test]
    fn stale_and_foreign_completion_denied() {
        let mut p=IecProtocol::new();let mut b=Mock::new();b.status=1;
        assert_eq!(p.invalidate(&mut b,1),Err(IecError::Stale));assert_eq!(b.submitted,0);
        let mut p=IecProtocol::new();let mut b=Mock::new();b.wrong=true;
        assert_eq!(p.invalidate(&mut b,1),Err(IecError::Stale));assert!(p.quarantined());
    }
    #[test]
    fn failed_backend_and_unowned_queue_denied() {
        for scenario in 0..3 {
            let mut p=IecProtocol::new();let mut b=Mock::new();
            match scenario {0=>b.clear=false,1=>b.submit=false,_=>b.healthy=false}
            assert!(p.invalidate(&mut b,1).is_err());assert!(p.quarantined());
        }
    }
    #[test]
    fn invalid_budget_and_nonce_exhaustion_never_submit() {
        let mut p=IecProtocol::new();let mut b=Mock::new();
        for n in [0,1_000_001] {assert_eq!(p.invalidate(&mut b,n),Err(IecError::Budget));}
        assert_eq!(b.submitted,0);
        p.sequence=u32::MAX;
        assert_eq!(p.invalidate(&mut b,1),Err(IecError::Exhausted));
        assert!(p.quarantined());assert_eq!(b.submitted,0);
    }
}

// G05A.6d.9 — Intel VT-d 128-bit queued invalidation descriptors,
// global IEC (type 4), wait (type 5, SW bit 5, FN bit 6).
// Fixed 4 KiB queue with 256 descriptors, one always unused. The caller
// independently owns pinned queue/status pages and must check QI state.
// No live queue register access or descriptor publication in this model.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) struct QiPair {
    pub iec:[u64;2],pub wait:[u64;2],
    pub first:u16,pub second:u16,pub next_tail:u16,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum QiError { Address, Nonce, Pointer, Full, Readback }
#[allow(dead_code)]
impl QiPair {
    pub(crate) fn new(queue:u64,status:u64,nonce:u32,head:u16,tail:u16)->Result<Self,QiError>{
        if queue&4095!=0 || !(0x100000..0x200000).contains(&queue) ||
            status&3!=0 || !(0x100000..=0x1ffffc).contains(&status) ||
            status&!4095==queue{return Err(QiError::Address);}
        if nonce==0{return Err(QiError::Nonce);}
        if head>=4096 || tail>=4096 || head&15!=0 || tail&15!=0{return Err(QiError::Pointer);}
        let next=|p:u16|(p+16)&4095;
        let second=next(tail);let next_tail=next(second);
        if second==head || next_tail==head{return Err(QiError::Full);}
        Ok(Self{iec:[4,0],wait:[(u64::from(nonce)<<32)|(1<<5)|5,status],
            first:tail,second,next_tail})
    }
    pub(crate) fn verify(&self,first:[u64;2],second:[u64;2])->Result<(),QiError>{
        if first==self.iec && second==self.wait{Ok(())}else{Err(QiError::Readback)}
    }
}
#[cfg(test)]
mod qi_pair_tests{
    use super::*;
    #[test]fn exact_descriptor_encoding(){
        let p=QiPair::new(0x110000,0x120004,0x12345678,0,0).unwrap();
        assert_eq!(p.iec,[4,0]);assert_eq!(p.wait,[0x1234567800000025,0x120004]);
        assert_eq!((p.first,p.second,p.next_tail),(0,16,32));
        assert_eq!(p.verify(p.iec,p.wait),Ok(()));
    }
    #[test]fn wrap_and_full_ring(){
        let p=QiPair::new(0x110000,0x120000,1,32,4080).unwrap();
        assert_eq!((p.first,p.second,p.next_tail),(4080,0,16));
        for h in [0,16]{assert_eq!(QiPair::new(0x110000,0x120000,1,h,4080),Err(QiError::Full));}
        assert_eq!(QiPair::new(0x110000,0x120000,1,0,4070),Err(QiError::Pointer));
    }
    #[test]fn pinned_disjoint_addresses_and_nonce(){
        for (q,s) in [(0x110001,0x120000),(0x110000,0x110ffc),(0x110000,0x120002),(0x200000,0x120000),(0x110000,0x200000)]{
            assert_eq!(QiPair::new(q,s,1,0,0),Err(QiError::Address));
        }
        assert_eq!(QiPair::new(0x110000,0x120000,0,0,0),Err(QiError::Nonce));
    }
    #[test]fn all_single_bit_descriptor_corruptions_rejected(){
        let p=QiPair::new(0x110000,0x120000,7,0,0).unwrap();
        for word in 0..4{for bit in 0..64{
            let mut a=p.iec;let mut b=p.wait;
            if word<2{a[word]^=1u64<<bit;}else{b[word-2]^=1u64<<bit;}
            assert_eq!(p.verify(a,b),Err(QiError::Readback));
        }}
    }
}

// G05A.6d.10 — VT-d legacy 128-bit QI activation protocol.
// Intel VT-d architecture, queued invalidation and IQA/IQH/IQT/GCMD/GSTS.
// Sole monitor owner, fixed pinned zeroed queue, all endpoints quiescent.
// Register backend can be MMIO; no guest wiring or hardware proof yet.
const IQH:usize=0x80;
const IQT:usize=0x88;
const IQA:usize=0x90;
const QIES:u32=1<<26;
const QI_FSTS:usize=0x34;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum QiEnableError { Address, Profile, State, Memory, Readback, Timeout }
#[allow(dead_code)]
pub(crate) struct QiActivation { attempted:bool, active:bool }
#[allow(dead_code)]
impl QiActivation {
    pub(crate) const fn new()->Self{Self{attempted:false,active:false}}
    pub(crate) fn active(&self)->bool{self.active}
    pub(crate) fn enable(&mut self,r:&mut impl Registers,root:u64,queue:u64,budget:u32,
        verified_zero_and_pinned:impl FnMut()->bool)->Result<(),QiEnableError>{
        self.enable_inner(r,root,queue,budget,false,verified_zero_and_pinned)
    }
    // QEMU's legacy Q35 IQA read returns the active queue address, which
    // remains zero until QIE latches the programmed base. This exception is
    // restricted to the isolated, terminal Q35 fixture; no descriptors or
    // tail advancement are permitted until exact post-QIES readback.
    // Reference: QEMU hw/i386/intel_iommu.c, vtd_mem_read / vtd_handle_gcmd_qie.
    pub(crate) fn enable_q35(&mut self,r:&mut impl Registers,root:u64,queue:u64,budget:u32,
        verified_zero_and_pinned:impl FnMut()->bool)->Result<(),QiEnableError>{
        self.enable_inner(r,root,queue,budget,true,verified_zero_and_pinned)
    }
    fn enable_inner(&mut self,r:&mut impl Registers,root:u64,queue:u64,budget:u32,
        q35_delayed_readback:bool,mut verified_zero_and_pinned:impl FnMut()->bool)->Result<(),QiEnableError>{
        if self.attempted{return Err(QiEnableError::State);}
        // Any attempted activation consumes the owner; never retry an
        // uncertain command and never reclaim its pinned memory.
        self.attempted=true;
        if [root,queue].iter().any(|&p|p&4095!=0 || !(0x100000..0x200000).contains(&p)) ||
            root==queue{return Err(QiEnableError::Address);}
        if !(1..=1_000_000).contains(&budget){return Err(QiEnableError::State);}
        let ver=r.read32(0);let cap=r.read64(8);let ecap=r.read64(16);
        let caps=crate::vtd::decode(crate::vtd::Registers{version:ver,cap,ecap,status:RTPS})
            .map_err(|_|QiEnableError::Profile)?;
        if !caps.queued_invalidation{return Err(QiEnableError::Profile);}
        let before=r.read32(GSTS);
        if before!=RTPS && before!=(RTPS|TES){return Err(QiEnableError::State);}
        if r.read64(ROOT_ADDR)!=root || r.read64(IQH)!=0 || r.read64(IQT)!=0 ||
            r.read64(IQA)!=0 || r.read32(QI_FSTS)&!0xff00!=0{return Err(QiEnableError::State);}
        if !verified_zero_and_pinned(){return Err(QiEnableError::Memory);}
        // QS=0 (256 slots), DW=0 (128-bit descriptors), no reserved bits.
        r.write64(IQT,0);
        r.write64(IQA,queue);
        let staged=r.read64(IQA);
        if (staged!=queue && !(q35_delayed_readback && staged==0)) ||
            r.read64(IQT)!=0 || r.read64(IQH)!=0 ||
            r.read32(GSTS)!=before || r.read64(ROOT_ADDR)!=root ||
            !verified_zero_and_pinned(){return Err(QiEnableError::Readback);}
        // Preserve TE if active; never echo the one-shot SRTP status.
        r.write32(GCMD,(before&TES)|QIES);
        for _ in 0..budget{
            let s=r.read32(GSTS);
            if r.read32(QI_FSTS)&!0xff00!=0 || r.read64(ROOT_ADDR)!=root{return Err(QiEnableError::State);}
            if s==before|QIES{
                if r.read64(IQA)!=queue || r.read64(IQH)!=0 || r.read64(IQT)!=0 ||
                    !verified_zero_and_pinned(){return Err(QiEnableError::Readback);}
                self.active=true;return Ok(());
            }
            if s!=before{return Err(QiEnableError::State);}
            core::hint::spin_loop();
        }
        Err(QiEnableError::Timeout)
    }
}
#[cfg(test)]
mod qi_activation_tests{
    use super::*;
    struct Fake{status:u32,queue:u64,head:u64,tail:u64,ecap:u64,ack:bool,bad:bool,delayed:bool,cmd:u32,writes:usize}
    impl Fake{fn new()->Self{Self{status:RTPS|TES,queue:0,head:0,tail:0,ecap:(0xf<<8)|2,
        ack:true,bad:false,delayed:false,cmd:0,writes:0}}}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{match o{0=>0x10,GSTS=>self.status,QI_FSTS=>0,_=>panic!()}}
        fn read64(&mut self,o:usize)->u64{match o{8=>2|(6<<8)|(47<<16)|(0x22<<24)|(3<<40),
            16=>self.ecap,ROOT_ADDR=>0x110000,IQH=>self.head,IQT=>self.tail,IQA=>if self.delayed && self.status&QIES==0{0}else{self.queue},_=>panic!()}}
        fn write32(&mut self,o:usize,v:u32){assert_eq!(o,GCMD);self.cmd=v;self.writes+=1;
            if self.ack{self.status|=QIES;}}
        fn write64(&mut self,o:usize,v:u64){self.writes+=1;match o{IQT=>self.tail=v,IQA=>{if !self.bad{self.queue=v;}},_=>panic!()}}
    }
    #[test]fn enable_preserves_te_and_has_exact_address(){
        let mut a=QiActivation::new();let mut b=Fake::new();
        assert_eq!(a.enable(&mut b,0x110000,0x120000,3,||true),Ok(()));
        assert!(a.active());assert_eq!(b.cmd,TES|QIES);assert_eq!(b.queue,0x120000);
        assert_eq!(a.enable(&mut b,0x110000,0x120000,3,||true),Err(QiEnableError::State));
    }
    #[test]fn rejects_foreign_queue_and_missing_capability(){
        for n in 0..4{let mut b=Fake::new();match n{0=>b.head=16,1=>b.tail=16,2=>b.queue=0x130000,_=>b.ecap&=!2};
            let mut a=QiActivation::new();assert!(a.enable(&mut b,0x110000,0x120000,3,||true).is_err());
            assert_eq!(b.writes,0);assert!(!a.active());}
    }
    #[test]fn timeout_and_readback_fail_terminally(){
        let mut a=QiActivation::new();let mut b=Fake::new();b.ack=false;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,2,||true),Err(QiEnableError::Timeout));
        b.ack=true;assert_eq!(a.enable(&mut b,0x110000,0x120000,2,||true),Err(QiEnableError::State));
        let mut a=QiActivation::new();let mut b=Fake::new();b.bad=true;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,2,||true),Err(QiEnableError::Readback));assert_eq!(b.cmd,0);
    }
    #[test]fn delayed_latch_is_fixture_only_and_post_readback_mandatory(){
        let mut a=QiActivation::new();let mut b=Fake::new();b.delayed=true;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,2,||true),Err(QiEnableError::Readback));
        assert_eq!(b.cmd,0);
        let mut a=QiActivation::new();let mut b=Fake::new();b.delayed=true;
        assert_eq!(a.enable_q35(&mut b,0x110000,0x120000,2,||true),Ok(()));
        assert!(a.active());
        let mut a=QiActivation::new();let mut b=Fake::new();b.delayed=true;b.bad=true;
        assert_eq!(a.enable_q35(&mut b,0x110000,0x120000,2,||true),Err(QiEnableError::Readback));
        assert!(!a.active());
    }
    #[test]fn invalid_memory_does_not_issue_command(){
        let mut a=QiActivation::new();let mut b=Fake::new();
        assert_eq!(a.enable(&mut b,0x110000,0x110000,2,||true),Err(QiEnableError::Address));assert_eq!(b.writes,0);
        let mut a=QiActivation::new();assert_eq!(a.enable(&mut b,0x110000,0x120000,2,||false),Err(QiEnableError::Memory));
        assert_eq!(b.writes,0);
    }
}

// G05A.6d.13 — serialized QI producer for a permanently pinned ring.
// Intel VT-d IQH/IQT/IQA, global IEC + status-write wait descriptor.
// Memory implementation must be monitor-owned and coherent with the IOMMU.
#[allow(dead_code)]
pub(crate) trait QiMemory {
    fn read_word(&mut self, offset:u16)->Option<u64>;
    fn write_word(&mut self, offset:u16, value:u64)->bool;
    fn read_status(&mut self)->Option<u32>;
    fn write_status(&mut self,value:u32)->bool;
    fn synchronize(&mut self)->bool;
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum QiSubmitError { State, Address, Memory, Timeout, Foreign, Exhausted }
#[allow(dead_code)]
pub(crate) struct QiProducer { root:u64,queue:u64,status:u64,tail:u16,nonce:u32,retired:bool }
#[allow(dead_code)]
impl QiProducer {
    pub(crate) fn new(root:u64,queue:u64,status:u64)->Option<Self>{
        QiPair::new(queue,status,1,0,0).ok()?;
        if root&4095!=0 || !(0x100000..0x200000).contains(&root) ||
            root==queue || root==status&!4095{return None;}
        Some(Self{root,queue,status,tail:0,nonce:0,retired:false})
    }
    fn healthy(&self,r:&mut (impl Registers+?Sized),expected:u32)->bool{
        r.read32(GSTS)==expected && r.read64(ROOT_ADDR)==self.root &&
            r.read64(IQA)==self.queue && r.read32(QI_FSTS)&!0xff00==0
    }
    pub(crate) fn submit(&mut self,r:&mut (impl Registers+?Sized),m:&mut impl QiMemory,
        expected:u32,budget:u32)->Result<u32,QiSubmitError>{
        if self.retired{return Err(QiSubmitError::State);}
        let result=self.run(r,m,expected,budget);
        if result.is_err(){self.retired=true;}result
    }
    fn run(&mut self,r:&mut (impl Registers+?Sized),m:&mut impl QiMemory,
        expected:u32,budget:u32)->Result<u32,QiSubmitError>{
        if !(1..=1_000_000).contains(&budget) ||
            expected&!( (1<<24)|(1<<25)|(1<<23)) !=RTPS|TES|QIES ||
            !self.healthy(r,expected) || r.read64(IQH)!=u64::from(self.tail) ||
            r.read64(IQT)!=u64::from(self.tail){return Err(QiSubmitError::State);}
        let nonce=self.nonce.checked_add(1).ok_or(QiSubmitError::Exhausted)?;
        if m.read_status()!=Some(self.nonce){return Err(QiSubmitError::Foreign);}
        let p=QiPair::new(self.queue,self.status,nonce,self.tail,self.tail)
            .map_err(|_|QiSubmitError::Address)?;
        if !m.write_status(0) || !m.synchronize() || m.read_status()!=Some(0){
            return Err(QiSubmitError::Memory);}
        for (off,word) in [(p.first,p.iec[0]),(p.first+8,p.iec[1]),
            (p.second,p.wait[0]),(p.second+8,p.wait[1])]{
            if !m.write_word(off,word){return Err(QiSubmitError::Memory);}
        }
        if !m.synchronize() || m.read_word(p.first)!=Some(p.iec[0]) ||
            m.read_word(p.first+8)!=Some(p.iec[1]) || m.read_word(p.second)!=Some(p.wait[0]) ||
            m.read_word(p.second+8)!=Some(p.wait[1]){return Err(QiSubmitError::Memory);}
        if !self.healthy(r,expected) || r.read64(IQH)!=u64::from(self.tail) ||
            r.read64(IQT)!=u64::from(self.tail) || m.read_status()!=Some(0){
            return Err(QiSubmitError::State);}
        r.write64(IQT,u64::from(p.next_tail));
        let mut progress=0;
        for _ in 0..budget{
            if !self.healthy(r,expected) || r.read64(IQT)!=u64::from(p.next_tail){
                return Err(QiSubmitError::State);}
            let h=r.read64(IQH);
            let step=if h==u64::from(p.first){0}else if h==u64::from(p.second){1}
                else if h==u64::from(p.next_tail){2}else{return Err(QiSubmitError::Foreign);};
            if step<progress{return Err(QiSubmitError::Foreign);}
            progress=step;
            if !m.synchronize(){return Err(QiSubmitError::Memory);}
            match m.read_status(){
                Some(0)=>{},
                Some(v) if v==nonce=>{
                    if h==u64::from(p.next_tail){
                        if !self.healthy(r,expected) || r.read64(IQT)!=u64::from(p.next_tail) ||
                            r.read64(IQH)!=u64::from(p.next_tail) || m.read_status()!=Some(nonce){
                            return Err(QiSubmitError::State);}
                        // The ring is monitor-owned; a changed descriptor is not
                        // reusable even if the completion word matches.
                        if m.read_word(p.first)!=Some(p.iec[0]) ||
                            m.read_word(p.first+8)!=Some(p.iec[1]) ||
                            m.read_word(p.second)!=Some(p.wait[0]) ||
                            m.read_word(p.second+8)!=Some(p.wait[1]){
                            return Err(QiSubmitError::Memory);
                        }
                        if !self.healthy(r,expected) || r.read64(IQT)!=u64::from(p.next_tail) ||
                            r.read64(IQH)!=u64::from(p.next_tail) || m.read_status()!=Some(nonce){
                            return Err(QiSubmitError::State);
                        }
                        self.tail=p.next_tail;self.nonce=nonce;return Ok(nonce);
                    }
                },
                _=>return Err(QiSubmitError::Foreign),
            }
            core::hint::spin_loop();
        }
        Err(QiSubmitError::Timeout)
    }
}
#[cfg(test)]
mod qi_producer_tests{
    use super::*;
    use std::{cell::Cell,rc::Rc};
    const STATE:u32=RTPS|TES|QIES;
    struct Fake{tail:u64,head:u64,ack:bool,status:Rc<Cell<u32>>,writes:u32,regress:bool,polls:u32}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{match o{GSTS=>STATE,QI_FSTS=>0,_=>panic!()}}
        fn read64(&mut self,o:usize)->u64{match o{ROOT_ADDR=>0x110000,IQA=>0x120000,IQH=>{if self.regress && self.writes>0{self.polls+=1;if self.polls==1{16}else{0}}else{self.head}},IQT=>self.tail,_=>panic!()}}
        fn write32(&mut self,_:usize,_:u32){panic!()}
        fn write64(&mut self,o:usize,v:u64){assert_eq!(o,IQT);self.tail=v;self.writes+=1;
            if self.ack{self.head=v;self.status.set(self.writes);}}
    }
    struct Mem{words:[u64;512],status:Rc<Cell<u32>>,bad:bool,corrupt_after_ack:bool,lose_ack_on_read:bool}
    impl QiMemory for Mem{
        fn read_word(&mut self,o:u16)->Option<u64>{if self.lose_ack_on_read && self.status.get()!=0 {self.status.set(0);}Some(self.words[usize::from(o/8)] ^ if self.corrupt_after_ack && self.status.get()!=0 {1}else{0})}
        fn write_word(&mut self,o:u16,v:u64)->bool{self.words[usize::from(o/8)]=if self.bad{v^1}else{v};true}
        fn read_status(&mut self)->Option<u32>{Some(self.status.get())}
        fn write_status(&mut self,v:u32)->bool{self.status.set(v);true}
        fn synchronize(&mut self)->bool{true}
    }
    fn fixture()->(QiProducer,Fake,Mem){
        let s=Rc::new(Cell::new(0));
        (QiProducer::new(0x110000,0x120000,0x130000).unwrap(),
         Fake{tail:0,head:0,ack:true,status:s.clone(),writes:0,regress:false,polls:0},
         Mem{words:[0;512],status:s,bad:false,corrupt_after_ack:false,lose_ack_on_read:false})
    }
    #[test]fn completed_ring_wrap_and_fresh_nonces(){
        let (mut p,mut r,mut m)=fixture();
        for n in 1..=129{assert_eq!(p.submit(&mut r,&mut m,STATE,2),Ok(n));}
        assert_eq!(r.tail,32);assert_eq!(r.head,32);assert_eq!(m.status.get(),129);
    }
    #[test]fn head_regression_retires_without_reusing_ring(){
        let (mut p,mut r,mut m)=fixture();r.ack=false;r.regress=true;
        assert_eq!(p.submit(&mut r,&mut m,STATE,3),Err(QiSubmitError::Foreign));
        assert_eq!(p.submit(&mut r,&mut m,STATE,3),Err(QiSubmitError::State));
        assert_eq!(r.writes,1);
    }
    #[test]fn completion_lost_during_descriptor_read_retires_ring(){
        let (mut p,mut r,mut m)=fixture();m.lose_ack_on_read=true;
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::State));
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::State));
        assert_eq!(r.writes,1);
    }
    #[test]fn changed_descriptor_after_ack_retires_ring(){
        let (mut p,mut r,mut m)=fixture();m.corrupt_after_ack=true;
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::Memory));
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::State));
        assert_eq!(r.writes,1);
    }
    #[test]fn timeout_retires_even_after_late_ack(){
        let (mut p,mut r,mut m)=fixture();r.ack=false;
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::Timeout));
        r.head=r.tail;m.status.set(1);
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::State));assert_eq!(r.writes,1);
    }
    #[test]fn stale_completion_and_corrupted_descriptor_no_tail_write(){
        let (mut p,mut r,mut m)=fixture();m.status.set(1);
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::Foreign));assert_eq!(r.writes,0);
        let (mut p,mut r,mut m)=fixture();m.bad=true;
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::Memory));assert_eq!(r.writes,0);
    }
    #[test]fn foreign_head_and_overlapping_memory_refused(){
        let (mut p,mut r,mut m)=fixture();r.head=16;
        assert_eq!(p.submit(&mut r,&mut m,STATE,2),Err(QiSubmitError::State));assert_eq!(r.writes,0);
        assert!(QiProducer::new(0x110000,0x120000,0x110004).is_none());
    }
}
