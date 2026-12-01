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
