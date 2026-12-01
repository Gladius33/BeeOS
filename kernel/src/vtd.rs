//! G05A.2: read-only legacy VT-d register decoding for the QEMU Q35 lab.
//! No commands, translation enable, requester assignment or interrupt remapping.
//! Register offsets and bit fields: Intel VT-d architecture specification,
//! register descriptions VER, CAP, ECAP and GSTS.
pub(crate) const LAB_BASE: u64 = 0xfed9_0000;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Registers { pub version:u32, pub cap:u64, pub ecap:u64, pub status:u32 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Capabilities {
    pub major:u8, pub minor:u8, pub mgaw:u8, pub sagaw:u8,
    pub domains:u32, pub iotlb_offset:u16, pub fault_offset:u16, pub fault_records:u16,
    pub coherent:bool, pub queued_invalidation:bool, pub interrupt_remapping:bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error { Profile, Invalid, Unsupported, Active }
pub(crate) fn lab_profile(inv:&crate::dmar::Inventory)->bool {
    // Deliberately narrow: no arbitrary firmware-supplied MMIO access.
    // A scoped DRHD is sufficient to read registers, NOT to establish DMA
    // coverage. Never infer requester ownership from this probe.
    inv.units.iter().flatten().count()==1 &&
        inv.units[0].is_some_and(|u|u.base==LAB_BASE && u.segment==0 && (u.include_all || u.scopes>0))
        && inv.reserved.iter().all(Option::is_none)
}
pub(crate) fn decode(r:Registers)->Result<Capabilities,Error>{
    if r.version==u32::MAX || r.cap==u64::MAX || r.ecap==u64::MAX ||
        r.status==u32::MAX || r.version&!0xff!=0 || r.cap==0 {
        return Err(Error::Invalid);
    }
    let major=((r.version>>4)&15) as u8;
    let minor=(r.version&15) as u8;
    let mgaw=(((r.cap>>16)&63)+1) as u8;
    let sagaw=((r.cap>>8)&31) as u8;
    let nd=(r.cap&7) as u32;
    if !(1..=2).contains(&major) || mgaw<32 || sagaw&0b00110==0 || nd>6 {
        return Err(Error::Unsupported);
    }
    // A foreign active translation or interrupt-remapping configuration
    // must not be adopted implicitly. This witness cannot take ownership.
    if r.status&((1<<31)|(1<<26)|(1<<25))!=0 {return Err(Error::Active);}
    let iotlb_offset=(((r.ecap>>8)&0x3ff)*16) as u16;
    let fault_offset=(((r.cap>>24)&0x3ff)*16) as u16;
    let fault_records=(((r.cap>>40)&0xff)+1) as u16;
    let io_end=u32::from(iotlb_offset)+16;
    let fault_end=u32::from(fault_offset)+u32::from(fault_records)*16;
    if iotlb_offset<0x40 || fault_offset<0x40 || io_end>4096 || fault_end>4096 ||
        (u32::from(iotlb_offset)<fault_end && u32::from(fault_offset)<io_end) {
        return Err(Error::Invalid);
    }
    Ok(Capabilities{major,minor,mgaw,sagaw,domains:1u32<<(4+2*nd),
        iotlb_offset,fault_offset,fault_records,coherent:r.ecap&1!=0,
        queued_invalidation:r.ecap&2!=0,interrupt_remapping:r.ecap&(1<<3)!=0})
}
pub(crate) fn inspect(inv:&crate::dmar::Inventory,read:impl FnOnce(u64)->Option<Registers>)
    ->Result<Capabilities,Error>{
    if !lab_profile(inv){return Err(Error::Profile);}
    decode(read(LAB_BASE).ok_or(Error::Invalid)?)
}
#[cfg(test)]
mod tests{
    use super::*;
    use crate::dmar::{Inventory,Unit,Reserved};
    fn regs()->Registers{
        Registers{version:0x10,cap:2|(0b00110<<8)|(47<<16)|(0x22<<24)|(3<<40),
            ecap:(0xf<<8)|11,status:0}
    }
    fn inv()->Inventory{
        let mut i=Inventory{width:39,flags:0,units:[None;8],reserved:[None;8]};
        i.units[0]=Some(Unit{segment:0,base:LAB_BASE,include_all:true,scopes:0});i
    }
    #[test]fn fields(){
        let c=decode(regs()).unwrap();
        assert_eq!((c.major,c.minor,c.mgaw,c.sagaw,c.domains),(1,0,48,6,256));
        assert_eq!((c.iotlb_offset,c.fault_offset,c.fault_records),(0xf0,0x220,4));
        assert!(c.coherent&&c.queued_invalidation&&c.interrupt_remapping);
        let r=regs(); assert!(decode(Registers{cap:(r.cap&!((31<<8)|(63<<16)))|(2<<8)|(38<<16),..r}).is_ok());
    }
    #[test]fn rejects_absent_or_unsupported(){
        let r=regs();
        for bad in [Registers{version:u32::MAX,..r},Registers{cap:0,..r},
            Registers{ecap:u64::MAX,..r},Registers{status:u32::MAX,..r},
            Registers{version:0,..r},Registers{cap:r.cap&!(31<<8),..r},
            Registers{cap:r.cap|7,..r}]{assert!(decode(bad).is_err());}
    }
    #[test]fn active_state_refused(){
        for bit in [31,26,25]{assert_eq!(decode(Registers{status:1<<bit,..regs()}),Err(Error::Active));}
    }
    #[test]fn register_ranges(){
        let r=regs();
        for ecap in [0,0x100<<8,0x22<<8]{assert_eq!(decode(Registers{ecap,..r}),Err(Error::Invalid));}
        let cap=(r.cap&!(0x3ff<<24))|(0xff<<24);
        assert_eq!(decode(Registers{cap,..r}),Err(Error::Invalid));
    }
    #[test]fn no_read_for_untrusted_profile(){
        let i=inv();assert!(inspect(&i,|base|{assert_eq!(base,LAB_BASE);Some(regs())}).is_ok());
        let mut scoped=i.clone();
        scoped.units[0].as_mut().unwrap().include_all=false;
        assert_eq!(inspect(&scoped,|_|panic!()),Err(Error::Profile));
        scoped.units[0].as_mut().unwrap().scopes=1;
        assert!(inspect(&scoped,|base|{assert_eq!(base,LAB_BASE);Some(regs())}).is_ok());
        let mut bad=i.clone();bad.units[0].as_mut().unwrap().base+=4096;
        assert_eq!(inspect(&bad,|_|panic!()),Err(Error::Profile));
        let mut bad=i.clone();bad.units[1]=bad.units[0];
        assert_eq!(inspect(&bad,|_|panic!()),Err(Error::Profile));
        let mut bad=i;bad.reserved[0]=Some(Reserved{segment:0,base:0x200000,limit:0x200fff,scopes:1});
        assert_eq!(inspect(&bad,|_|panic!()),Err(Error::Profile));
    }
}

// G05A.6d.3 — monitor-owned interrupt route lifecycle model.
// Intel VT-d architecture, interrupt remapping and interrupt-entry cache
// invalidation. Not an IRTE encoder or live hardware backend. A trusted
// monitor must bind the requester, reserve the vector, program a source-
// validating IRTE, mask the endpoint and obtain actual IEC acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct InterruptRoute {
    pub sid: u16,
    pub vector: u8,
    pub destination: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum RouteState { Vacant, Active(InterruptRoute), Revoking, Quarantined }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct RouteToken { slot: u16, epoch: u64 }
#[allow(dead_code)]
pub(crate) struct RouteSlot { slot: u16, state: RouteState, epoch: u64 }

#[allow(dead_code)]
impl RouteSlot {
    // M must assign unique indices from its pinned interrupt table.
    pub(crate) const fn new(slot: u16) -> Self {
        Self { slot, state: RouteState::Vacant, epoch: 0 }
    }
    // Fixed conservative laboratory vector range, not a system allocator.
    pub(crate) fn publish(&mut self, route: InterruptRoute, reserved: bool)
        -> Option<RouteToken>
    {
        if self.state != RouteState::Vacant || !reserved ||
            !(0x40..=0xdf).contains(&route.vector) { return None; }
        let Some(epoch) = self.epoch.checked_add(1) else {
            self.state = RouteState::Quarantined;
            return None;
        };
        self.epoch = epoch;
        self.state = RouteState::Active(route);
        Some(RouteToken { slot: self.slot, epoch })
    }
    pub(crate) fn permits(&self, token: RouteToken, route: InterruptRoute) -> bool {
        token.slot == self.slot && token.epoch == self.epoch && self.state == RouteState::Active(route)
    }
    pub(crate) fn begin_revoke(&mut self, token: RouteToken) -> bool {
        if token.slot != self.slot || token.epoch != self.epoch || !matches!(self.state, RouteState::Active(_)) {
            return false;
        }
        self.state = RouteState::Revoking;
        true
    }
    // Only the monitor may supply these observations. Missing evidence is
    // terminal quarantine, not permission to retry using the same slot.
    pub(crate) fn finish_revoke(&mut self, token: RouteToken,
        endpoint_masked: bool, entry_absent: bool, cache_ack: bool) -> bool
    {
        if token.slot != self.slot || token.epoch != self.epoch || self.state != RouteState::Revoking { return false; }
        let safe = endpoint_masked && entry_absent && cache_ack;
        self.state = if safe { RouteState::Vacant } else { RouteState::Quarantined };
        safe
    }
}

#[cfg(test)]
mod interrupt_route_tests {
    use super::*;
    fn route() -> InterruptRoute { InterruptRoute { sid: 0x20, vector: 0x50, destination: 1 } }
    #[test]
    fn exact_source_vector_and_destination_required() {
        let mut s = RouteSlot::new(0);
        let r = route();
        assert_eq!(s.publish(r, false), None);
        let token = s.publish(r, true).unwrap();
        assert!(s.permits(token, r));
        assert!(!s.permits(token, InterruptRoute { sid: 0x28, ..r }));
        assert!(!s.permits(token, InterruptRoute { vector: 0x51, ..r }));
        assert!(!s.permits(token, InterruptRoute { destination: 2, ..r }));
        assert_eq!(s.publish(r, true), None);
    }
    #[test]
    fn revocation_blocks_stale_tokens_and_reuse() {
        let mut s = RouteSlot::new(0);
        let r = route();
        let a = s.publish(r, true).unwrap();
        assert!(s.begin_revoke(a));
        assert!(!s.permits(a, r));
        assert_eq!(s.publish(r, true), None);
        assert!(s.finish_revoke(a, true, true, true));
        let b = s.publish(r, true).unwrap();
        assert_ne!(a, b);
        assert!(!s.begin_revoke(a));
        assert!(!s.permits(a, r));
        assert!(s.permits(b, r));
    }
    #[test]
    fn incomplete_revocation_is_terminal() {
        for mask in 0..7 {
            let mut s = RouteSlot::new(0);
            let a = s.publish(route(), true).unwrap();
            assert!(s.begin_revoke(a));
            assert!(!s.finish_revoke(a, mask & 1 != 0, mask & 2 != 0, mask & 4 != 0));
            assert!(!s.finish_revoke(a, true, true, true));
            assert_eq!(s.publish(route(), true), None);
        }
    }
    #[test]
    fn reserved_vectors_and_epoch_overflow_fail_closed() {
        let mut s = RouteSlot::new(0);
        for vector in [0, 0x20, 0x3f, 0xe0, 0xff] {
            assert_eq!(s.publish(InterruptRoute { vector, ..route() }, true), None);
        }
        s.epoch = u64::MAX;
        assert_eq!(s.publish(route(), true), None);
        assert_eq!(s.state, RouteState::Quarantined);
    }
}

#[cfg(test)]
mod interrupt_slot_binding_tests {
    use super::*;
    #[test]
    fn foreign_slot_cannot_authorize_or_revoke() {
        let r = InterruptRoute { sid: 0x20, vector: 0x50, destination: 1 };
        let mut a = RouteSlot::new(1);
        let mut b = RouteSlot::new(2);
        let ta = a.publish(r, true).unwrap();
        let tb = b.publish(r, true).unwrap();
        assert_ne!(ta, tb);
        assert!(!b.permits(ta, r));
        assert!(!b.begin_revoke(ta));
        assert!(b.begin_revoke(tb));
        assert!(!b.finish_revoke(ta, true, true, true));
        assert!(b.finish_revoke(tb, true, true, true));
    }
}
