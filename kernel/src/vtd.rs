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
