//! Legacy PCI configuration mechanism 1, fixed Q35 laboratory.
//! Read-only inventory, not requester coverage or bus-master control.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Function {
    pub device:u8,pub function:u8,pub vendor:u16,pub product:u16,
    pub command:u16,pub header:u8,pub class:u16,
}
pub(crate) fn address(device:u8,function:u8,offset:u8)->Option<u32>{
    if device>=32 || function>=8 || offset&3!=0{return None;}
    Some(0x80000000|(u32::from(device)<<11)|(u32::from(function)<<8)|u32::from(offset))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error { Capacity, Invalid }
pub(crate) fn scan(mut read:impl FnMut(u32)->u32,mut visit:impl FnMut(Function)->bool)->Result<u16,Error>{
    let mut count=0;
    for device in 0..32 {
        // Scan every function, including unexpected nonzero functions.
        for function in 0..8 {
            let mut reg=|offset|read(address(device,function,offset).unwrap());
            let id=reg(0);
            if id as u16==0xffff {continue;}
            if id as u16==0{return Err(Error::Invalid);}
            let command=reg(4) as u16;
            let class=(reg(8)>>16) as u16;
            let header=(reg(12)>>16) as u8;
            if header&0x7f>2{return Err(Error::Invalid);}
            if !visit(Function{device,function,vendor:id as u16,product:(id>>16) as u16,command,header,class}){
                return Err(Error::Capacity);
            }
            count+=1;
        }
    }
    Ok(count)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn address_bounds(){
        assert_eq!(address(31,7,252),Some(0x8000fffc));
        assert_eq!(address(32,0,0),None);
        assert_eq!(address(0,8,0),None);
        assert_eq!(address(0,0,1),None);
    }
    #[test]fn empty_bus(){
        let mut reads=0;
        assert_eq!(scan(|_|{reads+=1;u32::MAX},|_|panic!()),Ok(0));
        assert_eq!(reads,256);
    }
    fn sample(a:u32)->u32{
        if a&0xff00!=0x1900{return u32::MAX;}
        match a&255{0=>0x12348086,4=>4,8=>0x06040000,12=>0x00010000,_=>panic!()}
    }
    #[test]fn nonzero_function_and_master(){
        assert_eq!(scan(sample,|f|{
            assert_eq!((f.device,f.function,f.vendor,f.product),(3,1,0x8086,0x1234));
            assert_eq!((f.command,f.header,f.class),(4,1,0x0604));true
        }),Ok(1));
    }
    #[test]fn capacity(){assert_eq!(scan(sample,|_|false),Err(Error::Capacity));}
    #[test]fn invalid_header(){
        assert_eq!(scan(|a|if a&255==12{0x007f0000}else{sample(a)},|_|true),Err(Error::Invalid));
    }
}

// G05A.6d.1 — conservative PCIe extended capability inventory model.
// PCI Express Base Specification, Extended Capability Header (ID, version,
// next pointer). The caller must own a verified ECAM mapping; mechanism 1
// cannot read this space. No capability is enabled and no assignment granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum ExtGateError { Unreadable, Malformed, Unsupported, Duplicate }

#[allow(dead_code)]
pub(crate) fn check_extended_caps(
    mut read: impl FnMut(u16) -> Option<u32>,
) -> Result<(), ExtGateError> {
    let mut offset = 0x100u16;
    let mut seen = [false; 960];
    let mut allowed = 0u8;
    for _ in 0..960 {
        let index = usize::from((offset - 0x100) / 4);
        if seen[index] { return Err(ExtGateError::Malformed); }
        seen[index] = true;
        let h = read(offset).ok_or(ExtGateError::Unreadable)?;
        if h == u32::MAX { return Err(ExtGateError::Unreadable); }
        if h == 0 && offset == 0x100 { return Ok(()); }
        let id = (h & 0xffff) as u16;
        let version = (h >> 16) & 15;
        if id == 0 || version == 0 { return Err(ExtGateError::Malformed); }
        // Narrow diagnostic profile: only AER and Device Serial Number.
        // In particular ATS, PRI, PASID, ARI, SR-IOV and ACS are not accepted.
        // Unknown IDs must not silently expand the admitted profile.
        let bit = match (id, version) {
            (0x0001, 1 | 2) => 1,
            (0x0003, 1) => 2,
            _ => return Err(ExtGateError::Unsupported),
        };
        if allowed & bit != 0 { return Err(ExtGateError::Duplicate); }
        allowed |= bit;
        let next = (h >> 20) as u16;
        if next == 0 { return Ok(()); }
        if !(0x100..=0xffc).contains(&next) || next & 3 != 0 {
            return Err(ExtGateError::Malformed);
        }
        offset = next;
    }
    Err(ExtGateError::Malformed)
}

#[cfg(test)]
mod extended_gate_tests {
    use super::*;
    fn header(id: u32, next: u32) -> u32 { id | (1 << 16) | (next << 20) }
    #[test]
    fn empty_and_narrow_chain() {
        assert_eq!(check_extended_caps(|_| Some(0)), Ok(()));
        assert_eq!(check_extended_caps(|p| match p {
            0x100 => Some(header(1, 0x200)),
            0x200 => Some(header(3, 0)),
            _ => None,
        }), Ok(()));
    }
    #[test]
    fn unsafe_and_unknown_capabilities_denied() {
        for id in [0x000d, 0x000e, 0x000f, 0x0010, 0x0013, 0x001b, 0x9999] {
            assert_eq!(check_extended_caps(|_| Some(header(id, 0))),
                       Err(ExtGateError::Unsupported));
        }
    }
    #[test]
    fn malformed_links_cycles_and_duplicates() {
        for next in [0x004, 0x101, 0xfff, 0x100] {
            assert_eq!(check_extended_caps(|_| Some(header(1, next))),
                       Err(ExtGateError::Malformed));
        }
        assert_eq!(check_extended_caps(|p| Some(if p == 0x100 {
            header(1, 0x200)
        } else { header(3, 0x100) })), Err(ExtGateError::Malformed));
        assert_eq!(check_extended_caps(|p| Some(header(1, if p == 0x100 {0x200} else {0}))),
                   Err(ExtGateError::Duplicate));
    }
    #[test]
    fn absent_or_broken_read_never_admitted() {
        assert_eq!(check_extended_caps(|_| None), Err(ExtGateError::Unreadable));
        assert_eq!(check_extended_caps(|_| Some(u32::MAX)), Err(ExtGateError::Unreadable));
        assert_eq!(check_extended_caps(|p| if p == 0x100 {Some(header(1, 0x200))} else {Some(0)}),
                   Err(ExtGateError::Malformed));
        assert_eq!(check_extended_caps(|_| Some(1)), Err(ExtGateError::Malformed));
    }
}

// G05A.6d.12 — Intel VT-d remappable MSI format, single vector,
// SHV=0 and zero payload. This is a monitor-side message encoding model,
// not a PCI configuration write or proof of interrupt delivery.
// A hardware source-validating IRTE remains mandatory; no source ID is
// authenticated by the MSI address itself.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) struct RemapMsi { address:u64, data:u16 }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum RemapMsiError { Bounds, Ownership, Readback }
#[allow(dead_code)]
impl RemapMsi{
    pub(crate) fn new(index:u16,entries:u32,owned_slot:u16,observed_sid:u16,
        assigned_sid:u16)->Result<Self,RemapMsiError>{
        if !(2..=65536).contains(&entries) || !entries.is_power_of_two() ||
            u32::from(index)>=entries{return Err(RemapMsiError::Bounds);}
        if index!=owned_slot || observed_sid!=assigned_sid{return Err(RemapMsiError::Ownership);}
        let address=0xfee0_0000u64|((u64::from(index)&0x7fff)<<5)|
            ((u64::from(index)>>15)<<2)|(1<<4);
        Ok(Self{address,data:0})
    }
    pub(crate) fn words(self)->(u64,u16){(self.address,self.data)}
    pub(crate) fn verify(self,address:u64,data:u16)->Result<(),RemapMsiError>{
        if (address,data)==self.words(){Ok(())}else{Err(RemapMsiError::Readback)}
    }
}
#[cfg(test)]
mod remap_msi_tests{
    use super::*;
    #[test]fn exact_index_bit_layout(){
        for (i,a) in [(0,0xfee0_0010),(1,0xfee0_0030),(0x7fff,0xfeef_fff0),
            (0x8000,0xfee0_0014),(0xffff,0xfeef_fff4)]{
            let p=RemapMsi::new(i,65536,i,0x20,0x20).unwrap();assert_eq!(p.words(),(a,0));
            assert_eq!(p.verify(a,0),Ok(()));
        }
    }
    #[test]fn reject_foreign_slot_and_source(){
        assert_eq!(RemapMsi::new(1,256,2,0x20,0x20),Err(RemapMsiError::Ownership));
        assert_eq!(RemapMsi::new(1,256,1,0x20,0x28),Err(RemapMsiError::Ownership));
        for n in [0,1,3,257,65537]{assert_eq!(RemapMsi::new(0,n,0,0x20,0x20),Err(RemapMsiError::Bounds));}
        assert_eq!(RemapMsi::new(256,256,256,0x20,0x20),Err(RemapMsiError::Bounds));
    }
    #[test]fn reject_compatibility_subhandle_and_any_bit_corruption(){
        let p=RemapMsi::new(17,256,17,0x20,0x20).unwrap();let (a,d)=p.words();
        for bit in 0..64{assert_eq!(p.verify(a^(1u64<<bit),d),Err(RemapMsiError::Readback));}
        for bit in 0..16{assert_eq!(p.verify(a,d^(1u16<<bit)),Err(RemapMsiError::Readback));}
    }
    #[test]fn exhaustive_unique_index_roundtrip(){
        for i in 0..=u16::MAX{
            let p=RemapMsi::new(i,65536,i,0x20,0x20).unwrap();let (a,d)=p.words();
            assert_eq!(d,0);assert_eq!(a&0xfee0_001b,0xfee0_0010);
            let decoded=(((a>>5)&0x7fff)|(((a>>2)&1)<<15)) as u16;
            assert_eq!(decoded,i);
        }
    }
}

// G05A.6d.15 — PCI conventional MSI capability discovery and masked
// single-vector remappable message staging. PCI Local Bus Specification
// MSI capability; Intel VT-d remappable MSI format. Monitor owns config
// latch, identity, exact route and interrupt mask; no enable or live IRQ.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum MsiStageError { Identity, Capability, State, Readback, Io }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) struct MsiCapability { offset:u8, wide:bool, control:u16 }
#[allow(dead_code)]
pub(crate) trait MsiConfig {
    fn read(&mut self,offset:u8)->Option<u32>;
    fn write32(&mut self,offset:u8,value:u32)->bool;
    fn write16(&mut self,offset:u8,value:u16)->bool;
}
#[allow(dead_code)]
impl MsiCapability {
    pub(crate) fn discover(c:&mut impl MsiConfig,identity:u32)->Result<Self,MsiStageError>{
        Self::discover_with_enable(c,identity,false)
    }
    // Exact register offset for a separately authorized configuration adapter.
    pub(crate) fn control_offset(&self)->u8 { self.offset + 2 }
    // Read-only capability walk for the exact expected enable state.
    pub(crate) fn discover_with_enable(c:&mut impl MsiConfig,identity:u32,enabled:bool)->Result<Self,MsiStageError>{
        if identity as u16==0 || identity as u16==0xffff || c.read(0)!=Some(identity){
            return Err(MsiStageError::Identity);}
        let cmd=c.read(4).ok_or(MsiStageError::Io)?;
        let header=c.read(12).ok_or(MsiStageError::Io)?;
        if cmd as u16==u16::MAX || cmd&4!=0 || cmd&(1<<20)==0 ||
            header==u32::MAX || (header>>16)&0x7f!=0{return Err(MsiStageError::State);}
        let cap_root=c.read(0x34).ok_or(MsiStageError::Io)?;
        let mut p=(cap_root&0xff) as u8;
        let mut seen=[false;64];let mut used=[false;64];let mut found=None;let mut selected_header=0u32;
        for _ in 0..48{
            if p==0{
                if c.read(0)!=Some(identity) || c.read(4)!=Some(cmd){return Err(MsiStageError::Identity);}
                if c.read(12)!=Some(header) || c.read(0x34)!=Some(cap_root){return Err(MsiStageError::Capability);}
                let cap: Self=found.ok_or(MsiStageError::Capability)?;
                // Recheck the selected capability after walking the remaining list.
                let final_header=c.read(cap.offset).ok_or(MsiStageError::Io)?;
                if final_header!=selected_header || (final_header>>16) as u16!=(cap.control|u16::from(enabled)){
                    return Err(MsiStageError::State);
                }
                return Ok(cap);
            }
            if !(0x40..=0xfc).contains(&p)||p&3!=0{return Err(MsiStageError::Capability);}
            let index=usize::from(p/4);
            if seen[index]||used[index]{return Err(MsiStageError::Capability);}
            seen[index]=true;
            let h=c.read(p).ok_or(MsiStageError::Io)?;
            if h==u32::MAX{return Err(MsiStageError::Io);}
            match h as u8{
                5=>{
                    if found.is_some(){return Err(MsiStageError::Capability);}
                    let ctrl=(h>>16) as u16;
                    // Disabled, MME=0, no per-vector masking or extended
                    // message data, only standard 32/64-bit layouts.
                    if (ctrl&1!=0)!=enabled || ctrl&!0x008f!=0 || ((ctrl>>1)&7)>5{return Err(MsiStageError::State);}
                    let wide=ctrl&0x80!=0;let count=if wide{4}else{3};
                    if index+count>64 || (index+1..index+count).any(|i|seen[i]||used[i]){
                        return Err(MsiStageError::Capability);}
                    for i in index+1..index+count{used[i]=true;}
                    found=Some(Self{offset:p,wide,control:ctrl&!1});
                    selected_header=h;
                },
                0x11=>return Err(MsiStageError::Capability), // MSI-X unsupported
                _=>{}, // Other capabilities are not configured here.
            }
            p=(h>>8) as u8;
        }
        Err(MsiStageError::Capability)
    }
    // Read-only witness for the staged route before live IRTE publication.
    pub(crate) fn verify_staged(self,c:&mut impl MsiConfig,identity:u32,msg:RemapMsi,
        mut owned:impl FnMut()->bool)->Result<(),MsiStageError>{
        let (addr,data)=msg.words();
        let o=self.offset;
        let d=o+if self.wide{12}else{8};
        if addr>>32!=0 || !owned() || Self::discover(c,identity)?!=self {
            return Err(MsiStageError::State);
        }
        if c.read(o+4)!=Some(addr as u32) || (self.wide && c.read(o+8)!=Some(0)) ||
            c.read(d).map(|v|v as u16)!=Some(data) ||
            Self::discover(c,identity)?!=self || !owned(){
            return Err(MsiStageError::Readback);
        }
        Ok(())
    }
    pub(crate) fn stage(self,c:&mut impl MsiConfig,identity:u32,msg:RemapMsi,
        mut masked_and_owned:impl FnMut()->bool)->Result<(),MsiStageError>{
        if !masked_and_owned()||Self::discover(c,identity)?!=self{return Err(MsiStageError::State);}
        let (addr,data)=msg.words();
        if addr>>32!=0{return Err(MsiStageError::State);}
        let o=self.offset;
        // MSI Enable stays clear. Preserve the upper half of the data
        // DWORD and never use a full command/status write.
        if !masked_and_owned() || Self::discover(c,identity)?!=self{return Err(MsiStageError::State);}
        if !c.write32(o+4,addr as u32){return Err(MsiStageError::Io);}
        if c.read(o+4)!=Some(addr as u32){return Err(MsiStageError::Readback);}
        if self.wide {
            if !masked_and_owned() || Self::discover(c,identity)?!=self{return Err(MsiStageError::State);}
            if !c.write32(o+8,0){return Err(MsiStageError::Io);}
            if c.read(o+8)!=Some(0){return Err(MsiStageError::Readback);}
        }
        let d=o+if self.wide{12}else{8};
        if !masked_and_owned() || Self::discover(c,identity)?!=self{return Err(MsiStageError::State);}
        if !c.write16(d,data){return Err(MsiStageError::Io);}
        if c.read(o+4)!=Some(addr as u32) || (self.wide && c.read(o+8)!=Some(0)) ||
            c.read(d).map(|v|v as u16)!=Some(data) ||
            Self::discover(c,identity)?!=self || !masked_and_owned(){
            return Err(MsiStageError::Readback);}
        Ok(())
    }
}
// One-shot arming state machine for an already staged single MSI.
// No live caller yet. A failed transition quarantines the owner.
// Route admission and endpoint quiescence are independently verified.
#[allow(dead_code)]
pub(crate) struct MsiArming{attempted:bool,armed:bool,write_may_have_enabled:bool}
#[allow(dead_code)]
impl MsiArming{
    pub(crate) const fn new()->Self{Self{attempted:false,armed:false,write_may_have_enabled:false}}
    pub(crate) fn armed(&self)->bool{self.armed}
    // Disable only the exact previously staged capability. This is a
    // containment witness, not a drain or resource reuse certificate.
    pub(crate) fn disable_exposed(&self, c: &mut impl MsiConfig, identity: u32,
        cap: MsiCapability, mut monitor_owned: impl FnMut() -> bool)
        -> Result<(), MsiStageError> {
        if !self.write_may_have_enabled || !monitor_owned() {
            return Err(MsiStageError::State);
        }
        let o = cap.offset;
        let header = c.read(o).ok_or(MsiStageError::Io)?;
        if c.read(0) != Some(identity) || header as u8 != 5 ||
            MsiCapability::discover_with_enable(c, identity, header & (1 << 16) != 0) != Ok(cap) ||
            (header >> 16) as u16 & !1 != cap.control ||
            c.read(o) != Some(header) || !monitor_owned() {
            return Err(MsiStageError::State);
        }
        // The ownership callback may itself observe a concurrent transition.
        // Recheck the exact target after it returns, then recheck authority.
        if c.read(0) != Some(identity) || c.read(o) != Some(header) ||
            MsiCapability::discover_with_enable(c, identity, header & (1 << 16) != 0) != Ok(cap) ||
            !monitor_owned() {
            return Err(MsiStageError::State);
        }
        // The last authority observation may have changed the target itself.
        // This is a conservative witness; the monitor must still serialize access.
        if c.read(0) != Some(identity) || c.read(o) != Some(header) ||
            MsiCapability::discover_with_enable(c, identity, header & (1 << 16) != 0) != Ok(cap) {
            return Err(MsiStageError::State);
        }
        if header & (1 << 16) != 0 && !c.write16(o + 2, cap.control) {
            return Err(MsiStageError::Io);
        }
        if c.read(o) != Some(header & !(1 << 16)) ||
            c.read(0) != Some(identity) ||
            MsiCapability::discover(c, identity) != Ok(cap) || !monitor_owned() {
            return Err(MsiStageError::Readback);
        }
        // A final ownership observation can invalidate the readback witness.
        if c.read(o) != Some(header & !(1 << 16)) ||
            c.read(0) != Some(identity) ||
            MsiCapability::discover(c, identity) != Ok(cap) {
            return Err(MsiStageError::Readback);
        }
        Ok(())
    }
    // Sticky conservative witness: even a failed bus write may have taken effect.
    pub(crate) fn requires_quarantine(&self)->bool{self.write_may_have_enabled}
    pub(crate) fn arm(&mut self,c:&mut impl MsiConfig,identity:u32,cap:MsiCapability,msg:RemapMsi,
        mut admitted_and_quiescent:impl FnMut()->bool)->Result<(),MsiStageError>{
        if self.attempted{return Err(MsiStageError::State);}self.attempted=true;
        let (addr,data)=msg.words();let o=cap.offset;
        let d=o+if cap.wide{12}else{8};
        if !admitted_and_quiescent()||MsiCapability::discover(c,identity)?!=cap||
            c.read(o+4)!=Some(addr as u32)||(cap.wide&&c.read(o+8)!=Some(0))||
            c.read(d).map(|v|v as u16)!=Some(data){return Err(MsiStageError::State);}
        let header=c.read(o).ok_or(MsiStageError::Io)?;
        if header>>16!=u32::from(cap.control)||header as u8!=5||
            !admitted_and_quiescent()||c.read(0)!=Some(identity)||c.read(o)!=Some(header)||
            !admitted_and_quiescent(){
            return Err(MsiStageError::State);
        }
        // Recheck the staged payload after the final identity/header reads.
        // A changed message must never be enabled merely because its header
        // is stable. This is a witness, not an atomic hardware exclusion.
        if c.read(o+4)!=Some(addr as u32)||(cap.wide&&c.read(o+8)!=Some(0))||
            c.read(d).map(|v|v as u16)!=Some(data)||!admitted_and_quiescent(){
            return Err(MsiStageError::State);
        }
        // Revalidate the complete staged target after the final admission callback.
        // This is a conservative witness, not a substitute for monitor exclusion.
        if c.read(0)!=Some(identity)||c.read(o)!=Some(header)||
            MsiCapability::discover(c,identity)!=Ok(cap)||
            c.read(o+4)!=Some(addr as u32)||(cap.wide&&c.read(o+8)!=Some(0))||
            c.read(d).map(|v|v as u16)!=Some(data){return Err(MsiStageError::State);}
        // Only the upper halfword of the capability header is writable here.
        self.write_may_have_enabled = true;
        if !c.write16(o+2,cap.control|1){return Err(MsiStageError::Io);}
        // A failed post-write witness does not prove that MSI is disabled.
        // The caller must quarantine the endpoint before any reuse.
        if c.read(o)!=Some(header|(1<<16))||c.read(0)!=Some(identity)||
            MsiCapability::discover_with_enable(c,identity,true)!=Ok(cap)||
            c.read(o+4)!=Some(addr as u32)||(cap.wide&&c.read(o+8)!=Some(0))||
            c.read(d).map(|v|v as u16)!=Some(data)||!admitted_and_quiescent(){
            return Err(MsiStageError::Readback);
        }
        // The post-write authority observation may invalidate the payload witness.
        if c.read(o)!=Some(header|(1<<16))||c.read(0)!=Some(identity)||
            MsiCapability::discover_with_enable(c,identity,true)!=Ok(cap)||
            c.read(o+4)!=Some(addr as u32)||(cap.wide&&c.read(o+8)!=Some(0))||
            c.read(d).map(|v|v as u16)!=Some(data){
            return Err(MsiStageError::Readback);
        }
        self.armed=true;Ok(())
    }
}
#[cfg(test)]
mod msi_stage_tests{
    use super::*;
    #[test]
    fn arming_rejects_authority_loss_at_last_header_read() {
        use core::cell::Cell;
        struct Drift<'a> { inner: Fake, allowed: &'a Cell<bool>, headers: usize }
        impl MsiConfig for Drift<'_> {
            fn read(&mut self, o: u8) -> Option<u32> {
                let v = self.inner.read(o);
                if o == 0x40 {
                    self.headers += 1;
                    if self.headers == 3 { self.allowed.set(false); }
                }
                v
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, _: u8, _: u16) -> bool { panic!("unauthorized arm") }
        }
        let mut f = Fake::new(false);
        let cap = MsiCapability::discover(&mut f, ID).unwrap();
        let msg = RemapMsi::new(1,256,1,0x20,0x20).unwrap();
        cap.stage(&mut f, ID, msg, || true).unwrap();
        let allowed = Cell::new(true);
        let mut drift = Drift { inner: f, allowed: &allowed, headers: 0 };
        let mut arm = MsiArming::new();
        assert_eq!(arm.arm(&mut drift, ID, cap, msg, || allowed.get()), Err(MsiStageError::State));
        assert_eq!(drift.headers, 3);
        assert!(!arm.armed());
        assert!(!arm.requires_quarantine());
    }

    #[test]
    fn arming_rejects_payload_drift_in_final_admission() {
        use core::cell::Cell;
        struct Drift<'a> { inner: Fake, changed: &'a Cell<bool> }
        impl MsiConfig for Drift<'_> {
            fn read(&mut self, o: u8) -> Option<u32> {
                let v = self.inner.read(o);
                if o == 0x44 && self.changed.get() { v.map(|x| x ^ 4) } else { v }
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, _: u8, _: u16) -> bool { panic!("unexpected enable") }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let changed = Cell::new(false);
            let mut drift = Drift { inner: f, changed: &changed };
            let mut arm = MsiArming::new();
            let mut checks = 0;
            assert_eq!(arm.arm(&mut drift, ID, cap, msg(), || {
                checks += 1;
                if checks == 4 { changed.set(true); }
                true
            }), Err(MsiStageError::State));
            assert!(changed.get());
            assert!(!arm.armed());
            assert!(!arm.requires_quarantine());
        }
    }

    #[test]
    fn arming_post_write_callback_payload_drift_requires_quarantine() {
        use core::cell::Cell;
        struct Drift<'a> { inner: Fake, changed: &'a Cell<bool> }
        impl MsiConfig for Drift<'_> {
            fn read(&mut self, o: u8) -> Option<u32> {
                let v = self.inner.read(o);
                if o == 0x44 && self.changed.get() { v.map(|x| x ^ 4) } else { v }
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, o: u8, v: u16) -> bool { self.inner.write16(o, v) }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            f.writes.clear();
            let changed = Cell::new(false);
            let mut bus = Drift { inner: f, changed: &changed };
            let mut arm = MsiArming::new();
            let mut checks = 0;
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || {
                checks += 1;
                if checks == 5 { changed.set(true); }
                true
            }), Err(MsiStageError::Readback));
            assert!(changed.get());
            assert!(!arm.armed());
            assert!(arm.requires_quarantine());
            assert_eq!(bus.inner.writes.len(), 1);
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || true), Err(MsiStageError::State));
        }
    }

    #[test]
    fn arming_failed_post_write_witness_consumes_attempt() {
        let mut f = Fake::new(false);
        let cap = MsiCapability::discover(&mut f, ID).unwrap();
        cap.stage(&mut f, ID, msg(), || true).unwrap();
        f.writes.clear();
        let mut arm = MsiArming::new();
        let mut checks = 0;
        assert_eq!(arm.arm(&mut f, ID, cap, msg(), || {
            checks += 1;
            checks < 5
        }), Err(MsiStageError::Readback));
        assert!(!arm.armed());
        assert_eq!(f.writes.len(), 1);
        assert!(arm.requires_quarantine());
        assert_ne!(f.r[0x40/4] & (1 << 16), 0);
        assert_eq!(arm.arm(&mut f, ID, cap, msg(), || true), Err(MsiStageError::State));
        assert_eq!(f.writes.len(), 1);
    }

    #[test]
    fn capability_walk_rejects_terminal_link_drift() {
        struct LinkDrift { inner: Fake, reads: usize }
        impl MsiConfig for LinkDrift {
            fn read(&mut self, o: u8) -> Option<u32> {
                let value = self.inner.read(o)?;
                if o == 0x40 {
                    self.reads += 1;
                    if self.reads >= 2 { return Some(value ^ (0x80 << 8)); }
                }
                Some(value)
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, _: u8, _: u16) -> bool { panic!("unexpected write") }
        }
        for wide in [false, true] {
            for enabled in [false, true] {
                let mut inner = Fake::new(wide);
                if enabled { inner.r[0x40/4] |= 1 << 16; }
                let mut f = LinkDrift { inner, reads: 0 };
                assert!(MsiCapability::discover_with_enable(&mut f, ID, enabled).is_err());
                assert!(f.reads >= 2);
            }
        }
    }

    #[test]
    fn enabled_capability_walk_rejects_wrong_state_and_root() {
        for wide in [false,true] {
            let mut f=Fake::new(wide);
            let cap=MsiCapability::discover(&mut f,ID).unwrap();
            cap.stage(&mut f,ID,msg(),||true).unwrap();
            assert!(MsiCapability::discover_with_enable(&mut f,ID,true).is_err());
            let mut arm=MsiArming::new();
            arm.arm(&mut f,ID,cap,msg(),||true).unwrap();
            assert_eq!(MsiCapability::discover_with_enable(&mut f,ID,true),Ok(cap));
            assert!(MsiCapability::discover(&mut f,ID).is_err());
            f.r[0x34/4]=0;
            assert!(MsiCapability::discover_with_enable(&mut f,ID,true).is_err());
        }
    }

    #[test]
    fn exposed_msi_disable_requires_monitor_and_retains_exposure() {
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let mut arm = MsiArming::new();
            arm.arm(&mut f, ID, cap, msg(), || true).unwrap();
            f.writes.clear();
            assert_eq!(arm.disable_exposed(&mut f, ID, cap, || false),
                Err(MsiStageError::State));
            assert!(f.writes.is_empty());
            arm.disable_exposed(&mut f, ID, cap, || true).unwrap();
            assert_eq!(f.r[0x40/4] & (1 << 16), 0);
            assert_eq!(f.writes.len(), 1);
            assert!(arm.requires_quarantine());
        }
    }

    #[test]
    fn arming_rejects_root_drift_after_enable_and_retains_exposure() {
        struct Drift { inner: Fake }
        impl MsiConfig for Drift {
            fn read(&mut self, o: u8) -> Option<u32> { self.inner.read(o) }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, o: u8, v: u16) -> bool {
                assert!(self.inner.write16(o, v));
                self.inner.r[0x34/4] = 0;
                true
            }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            f.writes.clear();
            let mut bus = Drift { inner: f };
            let mut arm = MsiArming::new();
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || true), Err(MsiStageError::Readback));
            assert!(arm.requires_quarantine());
            assert!(!arm.armed());
            assert_eq!(bus.inner.writes.len(), 1);
        }
    }

    #[test]
    fn containment_rejects_root_drift_before_write_and_retains_exposure() {
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let mut arm = MsiArming::new();
            arm.arm(&mut f, ID, cap, msg(), || true).unwrap();
            f.writes.clear();
            f.r[0x34/4] = 0;
            assert_eq!(arm.disable_exposed(&mut f, ID, cap, || true),
                Err(MsiStageError::State));
            assert!(f.writes.is_empty());
            assert_ne!(f.r[0x40/4] & (1 << 16), 0);
            assert!(arm.requires_quarantine());
        }
    }

    #[test]
    fn containment_rejects_root_drift_during_second_authority_observation() {
        use core::cell::Cell;
        struct Drift<'a> { inner: Fake, detached: &'a Cell<bool> }
        impl MsiConfig for Drift<'_> {
            fn read(&mut self, o: u8) -> Option<u32> {
                if o == 0x34 && self.detached.get() { return Some(0); }
                self.inner.read(o)
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, _: u8, _: u16) -> bool { panic!("detached capability write") }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let mut arm = MsiArming::new();
            arm.arm(&mut f, ID, cap, msg(), || true).unwrap();
            f.writes.clear();
            let detached = Cell::new(false);
            let mut bus = Drift { inner: f, detached: &detached };
            let mut checks = 0;
            assert_eq!(arm.disable_exposed(&mut bus, ID, cap, || {
                checks += 1;
                if checks == 2 { detached.set(true); }
                true
            }), Err(MsiStageError::State));
            assert_eq!(checks, 2);
            assert!(bus.inner.writes.is_empty());
            assert!(arm.requires_quarantine());
        }
    }

    #[test]
    fn containment_rejects_final_authority_readback_drift() {
        use core::cell::Cell;
        struct Drift<'a> { inner: Fake, detached: &'a Cell<bool> }
        impl MsiConfig for Drift<'_> {
            fn read(&mut self, o: u8) -> Option<u32> {
                if o == 0x34 && self.detached.get() { return Some(0); }
                self.inner.read(o)
            }
            fn write32(&mut self, o: u8, v: u32) -> bool { self.inner.write32(o, v) }
            fn write16(&mut self, o: u8, v: u16) -> bool { self.inner.write16(o, v) }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let mut arm = MsiArming::new();
            arm.arm(&mut f, ID, cap, msg(), || true).unwrap();
            f.writes.clear();
            let detached = Cell::new(false);
            let mut bus = Drift { inner: f, detached: &detached };
            let mut checks = 0;
            assert_eq!(arm.disable_exposed(&mut bus, ID, cap, || {
                checks += 1;
                if checks == 4 { detached.set(true); }
                true
            }), Err(MsiStageError::Readback));
            assert_eq!(checks, 4);
            assert_eq!(bus.inner.writes.len(), 1);
            assert!(arm.requires_quarantine());
        }
    }

    #[test]
    fn arming_failed_bus_write_retains_exposure() {
        struct AmbiguousWrite { inner: Fake }
        impl MsiConfig for AmbiguousWrite {
            fn read(&mut self, o: u8) -> Option<u32> { self.inner.read(o) }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, o: u8, v: u16) -> bool {
                assert!(self.inner.write16(o, v));
                false
            }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            f.writes.clear();
            let mut bus = AmbiguousWrite { inner: f };
            let mut arm = MsiArming::new();
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || true), Err(MsiStageError::Io));
            assert!(arm.requires_quarantine());
            assert!(!arm.armed());
            assert_ne!(bus.inner.r[0x40/4] & (1 << 16), 0);
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || true), Err(MsiStageError::State));
            assert_eq!(bus.inner.writes.len(), 1);
        }
    }

    #[test]
    fn arming_rejects_payload_drift_before_enable() {
        struct Drift { inner: Fake, headers: usize }
        impl MsiConfig for Drift {
            fn read(&mut self, o: u8) -> Option<u32> {
                let v = self.inner.read(o);
                if o == 0x40 {
                    self.headers += 1;
                    if self.headers == 3 { self.inner.r[0x44/4] ^= 4; }
                }
                v
            }
            fn write32(&mut self, _: u8, _: u32) -> bool { panic!("unexpected write") }
            fn write16(&mut self, _: u8, _: u16) -> bool { panic!("unexpected enable") }
        }
        for wide in [false, true] {
            let mut f = Fake::new(wide);
            let cap = MsiCapability::discover(&mut f, ID).unwrap();
            cap.stage(&mut f, ID, msg(), || true).unwrap();
            let mut bus = Drift { inner: f, headers: 0 };
            let mut arm = MsiArming::new();
            assert_eq!(arm.arm(&mut bus, ID, cap, msg(), || true), Err(MsiStageError::State));
            assert!(!arm.requires_quarantine());
            assert!(!arm.armed());
        }
    }

    const ID:u32=0x11e81234;
    struct Fake{r:[u32;64],writes:Vec<(u8,u8,u32)>,bad:bool,root_drift:bool,root_reads:u32}
    impl Fake{fn new(wide:bool)->Self{let mut r=[0;64];r[0]=ID;r[1]=1<<20;r[0x34/4]=0x40;
        r[0x40/4]=5|if wide{1<<23}else{0};r[0x4c/4]=0xfacebeef;
        r[0x48/4]=0xfacebeef;Self{r,writes:Vec::new(),bad:false,root_drift:false,root_reads:0}}}
    impl MsiConfig for Fake{
        fn read(&mut self,o:u8)->Option<u32>{if o==0x34{self.root_reads+=1;if self.root_drift&&self.root_reads>1{return Some(0x60);}}Some(self.r[usize::from(o/4)])}
        fn write32(&mut self,o:u8,v:u32)->bool{self.writes.push((o,32,v));self.r[usize::from(o/4)]=if self.bad{v^1}else{v};true}
        fn write16(&mut self,o:u8,v:u16)->bool{self.writes.push((o,16,u32::from(v)));
            let i=usize::from(o/4);let shift=u32::from(o&2)*8;self.r[i]=(self.r[i]&!(0xffff<<shift))|(u32::from(v)<<shift);true}
    }
    fn msg()->RemapMsi{RemapMsi::new(1,256,1,0x20,0x20).unwrap()}
    #[test]fn arm_requires_staging_and_admission_and_is_single_use(){
        for wide in [false,true]{
            let mut f=Fake::new(wide);let c=MsiCapability::discover(&mut f,ID).unwrap();
            let mut a=MsiArming::new();
            assert!(a.arm(&mut f,ID,c,msg(),||true).is_err());assert!(f.writes.is_empty());
            c.stage(&mut f,ID,msg(),||true).unwrap();f.writes.clear();
            let mut a=MsiArming::new();let mut checks=0;
            assert!(a.arm(&mut f,ID,c,msg(),||{checks+=1;checks==1}).is_err());
            assert!(f.writes.is_empty());assert!(!a.armed());
            let mut a=MsiArming::new();assert_eq!(a.arm(&mut f,ID,c,msg(),||true),Ok(()));
            assert!(a.armed());assert_eq!(f.writes,[(0x42,16,u32::from(c.control|1))]);
            assert_eq!(a.arm(&mut f,ID,c,msg(),||true),Err(MsiStageError::State));
        }
    }
    #[test]fn staged_witness_rejects_drift_without_writes(){
        for wide in [false,true]{
            let mut f=Fake::new(wide);let p=MsiCapability::discover(&mut f,ID).unwrap();
            p.stage(&mut f,ID,msg(),||true).unwrap();f.writes.clear();
            assert_eq!(p.verify_staged(&mut f,ID,msg(),||true),Ok(()));
            let mut checks=0;
            assert_eq!(p.verify_staged(&mut f,ID,msg(),||{checks+=1;checks==1}),Err(MsiStageError::Readback));
            f.r[0x44/4]^=4;
            assert_eq!(p.verify_staged(&mut f,ID,msg(),||true),Err(MsiStageError::Readback));
            assert!(f.writes.is_empty());
        }
    }
    #[test]fn stage_both_layouts_never_enables_msi(){
        for wide in [false,true]{let mut f=Fake::new(wide);let p=MsiCapability::discover(&mut f,ID).unwrap();
            assert_eq!(p.stage(&mut f,ID,msg(),||true),Ok(()));assert_eq!(f.r[0x40/4]&1<<16,0);
            let d=if wide{0x4c}else{0x48};assert_eq!(f.r[d/4],0xface0000);
            assert_eq!(f.writes.last(),Some(&(d as u8,16,0)));assert_eq!(f.writes.len(),if wide{3}else{2});}
    }
    #[test]fn capability_root_drift_denied_without_writes(){
        let mut f=Fake::new(false);f.root_drift=true;
        assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::Capability));
        assert!(f.writes.is_empty());
    }
    #[test]fn malformed_chains_overlap_and_msix_denied(){
        for next in [0x40,0x44,0x41,0x20]{let mut f=Fake::new(false);f.r[0x40/4]|=next<<8;
            assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::Capability));}
        let mut f=Fake::new(false);f.r[0x40/4]|=0x60<<8;f.r[0x60/4]=0x11;
        assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::Capability));
    }
    #[test]fn foreign_identity_active_dma_and_enabled_msi_rejected(){
        let mut f=Fake::new(false);assert_eq!(MsiCapability::discover(&mut f,ID+1),Err(MsiStageError::Identity));
        f.r[1]|=4;assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::State));
        f.r[1]&=!4;f.r[0x40/4]|=1<<16;assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::State));
    }
    #[test]fn lost_ownership_stops_remaining_writes(){
        let mut f=Fake::new(true);let p=MsiCapability::discover(&mut f,ID).unwrap();
        let mut checks=0;
        assert_eq!(p.stage(&mut f,ID,msg(),||{checks+=1;checks<=2}),Err(MsiStageError::State));
        assert_eq!(f.writes.len(),1);assert_eq!(f.r[0x40/4]&1<<16,0);
    }
    #[test]fn reserved_multiple_message_capabilities_denied(){
        for n in [6u32,7]{let mut f=Fake::new(false);f.r[0x40/4]|=n<<17;
            assert_eq!(MsiCapability::discover(&mut f,ID),Err(MsiStageError::State));}
    }
    #[test]fn corrupt_address_readback_prevents_remaining_writes(){
        for wide in [false,true]{
            let mut f=Fake::new(wide);let p=MsiCapability::discover(&mut f,ID).unwrap();
            f.bad=true;
            assert_eq!(p.stage(&mut f,ID,msg(),||true),Err(MsiStageError::Readback));
            assert_eq!(f.writes.len(),1);assert_eq!(f.r[0x40/4]&1<<16,0);
        }
    }
    #[test]fn ownership_and_corrupt_readback_fail_closed(){
        let mut f=Fake::new(false);let p=MsiCapability::discover(&mut f,ID).unwrap();
        assert_eq!(p.stage(&mut f,ID,msg(),||false),Err(MsiStageError::State));assert!(f.writes.is_empty());
        f.bad=true;assert_eq!(p.stage(&mut f,ID,msg(),||true),Err(MsiStageError::Readback));
        assert_eq!(f.r[0x40/4]&1<<16,0);
    }
}
