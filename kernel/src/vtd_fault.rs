//! Test-only primary fault record inspection for the fixed legacy Q35 lab.
//! Intel VT-d FRCD, FSTS and CAP register descriptions; no generic handler.
use crate::vtd_root::Registers;
const GSTS:usize=0x1c;
const FSTS:usize=0x34;
const RTPS:u32=1<<30;
const TES:u32=1<<31;
const PPF:u32=1<<1;
const VALID:u64=1<<63;
const READ:u64=1<<62;
const EDU_SID:u16=0x20;
const CONTEXT_ABSENT:u64=2<<32;
const WRITE_PERMISSION:u64=5<<32;
const READ_PERMISSION:u64=6<<32;
// Fixed Q35 legacy fixture: QEMU may serialize PCI_NO_PASID as all
// ones in the low 16 bits of the invalid PV field (PP remains clear).
// Do not accept a present PASID, arbitrary PV values or foreign bits.
const QEMU_NO_PASID_PV:u64=0xffff<<40;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Profile,State,Foreign,Overflow,Unstable,Timeout,Clear}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Direction{Read,Write}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Fault{pub address:u64,pub direction:Direction,pub source:u16}
fn layout(r:&mut impl Registers,enabled:bool)->Result<crate::vtd::Capabilities,Error>{
    let status=r.read32(GSTS);
    if status!=(RTPS|if enabled{TES}else{0}){return Err(Error::State);}
    // Decode immutable CAP/ECAP layout separately from the already checked
    // exact current state. Do not treat active translation as foreign here.
    let ver=r.read32(0);let cap=r.read64(8);let ecap=r.read64(16);
    crate::vtd::decode(crate::vtd::Registers{version:ver,cap,ecap,status:RTPS})
        .map_err(|_|Error::Profile)
}
fn snapshot(r:&mut impl Registers,enabled:bool)->Result<Option<(usize,u64,u64)>,Error>{
    let c=layout(r,enabled)?;
    let status=r.read32(FSTS);
    // Only PPF and its index are permitted; overflow/other errors invalidate
    // evidence. A stale index with no pending record is harmless.
    if status&!0xff02!=0{return Err(Error::Overflow);}
    let mut found=None;
    for i in 0..usize::from(c.fault_records){
        let offset=usize::from(c.fault_offset)+16*i;
        let high=r.read64(offset+8);
        if high&VALID==0{continue;}
        let low=r.read64(offset);
        if r.read64(offset+8)!=high{return Err(Error::Unstable);}
        if found.is_some(){return Err(Error::Foreign);}
        found=Some((offset,low,high));
    }
    if r.read32(FSTS)!=status || found.is_some()!=(status&PPF!=0){
        return Err(Error::Unstable);
    }
    Ok(found)
}
/// Read-only diagnostic snapshot; never clears an unexpected record.
pub(crate) fn diagnostic(r:&mut impl Registers)->Result<Option<(u64,u64)>,Error>{
    snapshot(r,true).map(|record|record.map(|(_,low,high)|(low,high)))
}
pub(crate) fn require_empty(r:&mut impl Registers,enabled:bool)->Result<(),Error>{
    if snapshot(r,enabled)?.is_some(){Err(Error::Foreign)}else{Ok(())}
}
/// A single matching fault with a previously empty log is required.
/// Clear only the validated record's W1C bit, then recheck the full log.
/// This does not establish absence of other collapsed hardware requests.
pub(crate) fn take_edu_denial(r:&mut impl Registers,page:u64,direction:Direction,budget:u32)
    ->Result<Fault,Error>{
    if page&4095!=0 || !(0x100000..0x200000).contains(&page){return Err(Error::Profile);}
    take_edu_fault(r,page,direction,CONTEXT_ABSENT,budget)
}
/// The exact fixed-plan probe must report a second-level permission fault.
/// A context-absent fault would not demonstrate a selective mapping.
pub(crate) fn take_edu_selective_denial(r:&mut impl Registers,plan:crate::vtd_mapping::Plan,
    probe:crate::vtd_mapping::Probe,direction:Direction,budget:u32)->Result<Fault,Error>{
    let page=plan.probe_iova(probe).ok_or(Error::Profile)?;
    let reason=match direction{Direction::Write=>WRITE_PERMISSION,Direction::Read=>READ_PERMISSION};
    take_edu_fault(r,page,direction,reason,budget)
}
/// An exact permission fault on the assigned IOVA; refuse to treat a
/// permitted direction as a denial experiment.
pub(crate) fn take_edu_rights_denial(r:&mut impl Registers,plan:crate::vtd_mapping::Plan,
    direction:Direction,budget:u32)->Result<Fault,Error>{
    if plan.permits(direction==Direction::Write){return Err(Error::Profile);}
    let reason=match direction{Direction::Write=>WRITE_PERMISSION,Direction::Read=>READ_PERMISSION};
    take_edu_fault(r,crate::vtd_mapping::IOVA,direction,reason,budget)
}
/// Reissue the exact previously granted IOVA only after acknowledged
/// context removal. An absent-context fault is required, not a PTE fault.
pub(crate) fn take_edu_revoked(r:&mut impl Registers,direction:Direction,budget:u32)->Result<Fault,Error>{
    take_edu_fault(r,crate::vtd_mapping::IOVA,direction,CONTEXT_ABSENT,budget)
}
fn take_edu_fault(r:&mut impl Registers,page:u64,direction:Direction,reason:u64,budget:u32)
    ->Result<Fault,Error>{
    take_exact_fault(r,EDU_SID,page,direction,reason,budget)
}
/// Exact fixed dual-laboratory identities, not arbitrary PCI requester IDs.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum DualRequester{A,B}
impl DualRequester{
    fn sid(self)->u16{match self{Self::A=>0x20,Self::B=>0x28}}
}
/// An absent-context witness at the fixed lab IOVA. Useful before publication
/// or after revocation. A fault from the other EDU never counts or gets cleared.
#[allow(dead_code)]
pub(crate) fn take_dual_unmapped(r:&mut impl Registers,requester:DualRequester,
    direction:Direction,budget:u32)->Result<Fault,Error>{
    take_exact_fault(r,requester.sid(),crate::vtd_mapping::IOVA,direction,CONTEXT_ABSENT,budget)
}
/// Require a second-level permission fault from the requesting EDU at
/// the exact other domain's data-frame address used as IOVA.
pub(crate) fn take_dual_peer_denial(r:&mut impl Registers,plan:&crate::vtd_mapping::DualPlan,
    requester:DualRequester,direction:Direction,budget:u32)->Result<Fault,Error>{
    let d=match requester{DualRequester::A=>0,DualRequester::B=>1};
    let address=plan.peer_iova(d).ok_or(Error::Profile)?;
    let reason=match direction{Direction::Write=>WRITE_PERMISSION,Direction::Read=>READ_PERMISSION};
    take_exact_fault(r,requester.sid(),address,direction,reason,budget)
}
fn take_exact_fault(r:&mut impl Registers,sid:u16,page:u64,direction:Direction,reason:u64,budget:u32)
    ->Result<Fault,Error>{
    for _ in 0..budget{
        if let Some((offset,low,high))=snapshot(r,true)?{
            let expected=VALID|reason|u64::from(sid)|
                if direction==Direction::Read{READ}else{0};
            let exact=high==expected || ((reason==WRITE_PERMISSION || reason==READ_PERMISSION) &&
                high==expected|QEMU_NO_PASID_PV);
            if !exact || low!=page{return Err(Error::Foreign);}
            r.write64(offset+8,VALID);
            if require_empty(r,true).is_err(){return Err(Error::Clear);}
            return Ok(Fault{address:page,direction,source:sid});
        }
        core::hint::spin_loop();
    }
    Err(Error::Timeout)
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Fake{status:u32,fsts:u32,low:u64,high:u64,second:u64,writes:Vec<(usize,u64)>,stuck:bool}
    impl Fake{
        fn new()->Self{Self{status:RTPS|TES,fsts:PPF,low:0x120000,
            high:VALID|CONTEXT_ABSENT|u64::from(EDU_SID),second:0,writes:Vec::new(),stuck:false}}
    }
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{match o{0=>0x10,GSTS=>self.status,FSTS=>self.fsts,_=>panic!()}}
        fn read64(&mut self,o:usize)->u64{match o{
            8=>2|(6<<8)|(47<<16)|(0x22<<24)|(1<<40),16=>0xf<<8,
            0x220=>self.low,0x228=>self.high,0x230=>0,0x238=>self.second,_=>panic!()}}
        fn write32(&mut self,_:usize,_:u32){panic!()}
        fn write64(&mut self,o:usize,v:u64){
            assert_eq!((o,v),(0x228,VALID));self.writes.push((o,v));
            if !self.stuck{self.high&=!VALID;self.fsts&=!PPF;}
        }
    }
    #[test]fn exact_fault_and_w1c_only(){
        let mut f=Fake::new();
        assert_eq!(take_edu_denial(&mut f,0x120000,Direction::Write,3),
            Ok(Fault{address:0x120000,direction:Direction::Write,source:0x20}));
        assert_eq!(f.writes,vec![(0x228,VALID)]);
        assert_eq!(require_empty(&mut f,true),Ok(()));
        let mut f=Fake::new();f.high|=READ;
        assert!(take_edu_denial(&mut f,0x120000,Direction::Read,3).is_ok());
    }
    #[test]fn foreign_or_overflow_is_never_cleared(){
        for mode in 0..6{
            let mut f=Fake::new();
            match mode{0=>f.high^=1,1=>f.low+=4096,2=>f.high|=READ,
                3=>f.fsts|=1,4=>f.second=VALID,5=>f.high^=3<<32,_=>unreachable!()}
            assert!(take_edu_denial(&mut f,0x120000,Direction::Write,3).is_err());
            assert!(f.writes.is_empty());
        }
    }
    #[test]fn selective_denial_requires_exact_permission_reason_and_iova(){
        use crate::vtd_mapping::{Plan,Probe,Rights,IOVA};
        let plan=Plan::new([0x110000,0x120000,0x130000,0x140000,0x150000,0x160000],
            Rights::ReadWrite,2,39,256).unwrap();
        for (dir,reason,bits) in [(Direction::Write,WRITE_PERMISSION,0),(Direction::Read,READ_PERMISSION,READ)]{
            let mut f=Fake::new();f.low=IOVA+4096;
            f.high=VALID|reason|bits|u64::from(EDU_SID);
            assert!(take_edu_selective_denial(&mut f,plan,Probe::Upper,dir,3).is_ok());
            assert_eq!(f.writes,vec![(0x228,VALID)]);
            let mut f=Fake::new();f.low=IOVA+4096;
            f.high=VALID|reason|bits|u64::from(EDU_SID)|QEMU_NO_PASID_PV;
            assert!(take_edu_selective_denial(&mut f,plan,Probe::Upper,dir,3).is_ok());
            for mode in 0..7{
                let mut f=Fake::new();f.low=IOVA+4096;f.high=VALID|reason|bits|u64::from(EDU_SID);
                match mode{0=>f.high=VALID|CONTEXT_ABSENT|bits|u64::from(EDU_SID),
                    1=>f.high^=READ,2=>f.high^=1,3=>f.low=IOVA,4=>f.fsts|=1,5=>f.high|=1<<40,6=>f.high|=1<<61,_=>unreachable!()}
                assert!(take_edu_selective_denial(&mut f,plan,Probe::Upper,dir,3).is_err());
                assert!(f.writes.is_empty());
            }
        }
        let mut f=Fake::new();
        assert_eq!(take_edu_selective_denial(&mut f,plan,Probe::Table(5),Direction::Write,3),Err(Error::Profile));
        assert!(f.writes.is_empty());
    }
    #[test]fn rights_fault_only_for_direction_denied_by_plan(){
        use crate::vtd_mapping::{Plan,Rights,IOVA};
        let base=Plan::new([0x110000,0x120000,0x130000,0x140000,0x150000,0x160000],
            Rights::ReadWrite,2,39,256).unwrap();
        for (rights,dir,reason,bits) in [(Rights::Read,Direction::Write,WRITE_PERMISSION,0),
            (Rights::Write,Direction::Read,READ_PERMISSION,READ)]{
            let mut f=Fake::new();f.low=IOVA;f.high=VALID|reason|bits|u64::from(EDU_SID);
            assert_eq!(take_edu_rights_denial(&mut f,base,dir,3),Err(Error::Profile));
            assert!(f.writes.is_empty());
            assert!(take_edu_rights_denial(&mut f,base.with_rights(rights),dir,3).is_ok());
        }
    }
    #[test]fn revoked_iova_requires_context_absence_not_permission_fault(){
        for dir in [Direction::Write,Direction::Read]{
            let bits=if dir==Direction::Read{READ}else{0};
            let mut f=Fake::new();f.low=crate::vtd_mapping::IOVA;f.high|=bits;
            assert!(take_edu_revoked(&mut f,dir,3).is_ok());
            let mut f=Fake::new();f.low=crate::vtd_mapping::IOVA;
            f.high=VALID|bits|u64::from(EDU_SID)|if dir==Direction::Read{READ_PERMISSION}else{WRITE_PERMISSION};
            assert_eq!(take_edu_revoked(&mut f,dir,3),Err(Error::Foreign));
            assert!(f.writes.is_empty());
            let mut f=Fake::new();f.low=crate::vtd_mapping::IOVA+4096;f.high|=bits;
            assert_eq!(take_edu_revoked(&mut f,dir,3),Err(Error::Foreign));
            assert!(f.writes.is_empty());
        }
    }
    #[test]fn dual_fault_rejects_other_requester_without_clearing(){
        use crate::vtd_mapping::IOVA;
        for (requester,sid,other) in [(DualRequester::A,0x20u16,0x28u16),(DualRequester::B,0x28,0x20)]{
            for direction in [Direction::Read,Direction::Write]{
                let bits=if direction==Direction::Read{READ}else{0};
                let mut f=Fake::new();f.low=IOVA;f.high=VALID|CONTEXT_ABSENT|bits|u64::from(sid);
                assert_eq!(take_dual_unmapped(&mut f,requester,direction,3),Ok(Fault{address:IOVA,direction,source:sid}));
                assert_eq!(f.writes,vec![(0x228,VALID)]);
                for mode in 0..6{
                    let mut f=Fake::new();f.low=IOVA;f.high=VALID|CONTEXT_ABSENT|bits|u64::from(sid);
                    match mode{0=>f.high=VALID|CONTEXT_ABSENT|bits|u64::from(other),1=>f.low+=4096,
                        2=>f.high^=READ,3=>f.high^=7<<32,4=>f.second=VALID,5=>f.high|=1<<61,_=>unreachable!()}
                    assert!(take_dual_unmapped(&mut f,requester,direction,3).is_err());
                    assert!(f.writes.is_empty());
                }
            }
        }
    }
    #[test]fn dual_peer_fault_authenticates_requester_address_direction_and_reason(){
        use crate::vtd_mapping::{DualPlan,Rights};
        let plan=DualPlan::new([0x110000,0x111000,0x112000,0x113000,0x114000,0x115000,
            0x116000,0x117000,0x118000,0x119000],[Rights::ReadWrite;2],2,39,256).unwrap();
        for (d,req) in [DualRequester::A,DualRequester::B].into_iter().enumerate(){
            let address=plan.peer_iova(d).unwrap();
            for (dir,reason,bits) in [(Direction::Write,WRITE_PERMISSION,0),(Direction::Read,READ_PERMISSION,READ)]{
                for mode in 0..7{
                    let mut f=Fake::new();f.low=address;f.high=VALID|reason|bits|u64::from(req.sid());
                    match mode{0=>{},1=>f.high|=QEMU_NO_PASID_PV,2=>f.high^=8,
                        3=>f.low=crate::vtd_mapping::IOVA,4=>f.high^=READ,
                        5=>f.high=VALID|CONTEXT_ABSENT|bits|u64::from(req.sid()),6=>f.second=VALID,_=>unreachable!()}
                    assert_eq!(take_dual_peer_denial(&mut f,&plan,req,dir,3).is_ok(),mode<2);
                    assert_eq!(f.writes.len(),usize::from(mode<2));
                }
            }
        }
    }
    #[test]fn no_fault_or_stuck_record_is_not_a_denial_witness(){
        let mut f=Fake::new();f.high=0;f.fsts=0;
        assert_eq!(take_edu_denial(&mut f,0x120000,Direction::Write,3),Err(Error::Timeout));
        assert!(f.writes.is_empty());
        let mut f=Fake::new();f.stuck=true;
        assert_eq!(take_edu_denial(&mut f,0x120000,Direction::Write,3),Err(Error::Clear));
        assert_eq!(f.writes.len(),1);
        let mut f=Fake::new();f.status=RTPS;
        assert_eq!(take_edu_denial(&mut f,0x120000,Direction::Write,3),Err(Error::State));
    }
}
