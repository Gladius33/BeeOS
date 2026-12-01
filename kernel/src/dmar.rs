//! G05A.1: bounded read-only DMAR inventory. No MMIO or DMA authorization.
//! Intel VT-d architecture specification, BIOS considerations (DMAR).
//! Unsupported records fail closed; PCI topology resolution is a later gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error { Io, Format, Checksum, Unsupported, Duplicate, Capacity, Missing }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unit { pub segment: u16, pub base: u64, pub include_all: bool, pub scopes: u16 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reserved { pub segment: u16, pub base: u64, pub limit: u64, pub scopes: u16 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Inventory {
    pub width: u8, pub flags: u8,
    pub units: [Option<Unit>; 8], pub reserved: [Option<Reserved>; 8],
}
type Result<T> = core::result::Result<T, Error>;
fn u16at(b: &[u8], i: usize) -> u16 { u16::from_le_bytes([b[i], b[i+1]]) }
fn u32at(b: &[u8], i: usize) -> u32 { u32::from_le_bytes(b[i..i+4].try_into().unwrap()) }
fn u64at(b: &[u8], i: usize) -> u64 { u64::from_le_bytes(b[i..i+8].try_into().unwrap()) }
fn read<const N: usize>(r: &mut impl FnMut(u64, &mut [u8])->bool, a: u64) -> Result<[u8;N]> {
    let mut b=[0;N];
    a.checked_add(N as u64).ok_or(Error::Format)?;
    if !r(a,&mut b) { return Err(Error::Io); }
    Ok(b)
}
fn scopes(r: &mut impl FnMut(u64,&mut [u8])->bool, a:u64, len:u32, rmrr:bool)->Result<u16> {
    let mut off=0; let mut count=0u16;
    while off<len {
        if len-off<8 {return Err(Error::Format);}
        let h=read::<6>(r,a+u64::from(off))?;
        let n=u32::from(h[1]);
        if n<8 || n>len-off || (n-6)%2!=0 || h[2]!=0 || h[3]!=0 {return Err(Error::Format);}
        if !(1..=4).contains(&h[0]) || (rmrr && h[0]>2) {return Err(Error::Unsupported);}
        // Enumeration ID is meaningful for IOAPIC/HPET, not ordinary PCI scopes.
        if h[0]<=2 && h[4]!=0 {return Err(Error::Format);}
        for p in (6..n).step_by(2) {
            let path=read::<2>(r,a+u64::from(off+p))?;
            if path[0]>31 || path[1]>7 {return Err(Error::Format);}
        }
        count=count.checked_add(1).ok_or(Error::Capacity)?;
        if count>128 {return Err(Error::Capacity);}
        off+=n;
    }
    Ok(count)
}
pub(crate) fn parse(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64,n:u32)->Result<Inventory> {
    if !(48..=65536).contains(&n) || a.checked_add(u64::from(n)).is_none() {return Err(Error::Format);}
    let h=read::<48>(r,a)?;
    if &h[..4]!=b"DMAR" || u32at(&h,4)!=n {return Err(Error::Format);}
    if h[8]!=1 || !(31..=63).contains(&h[36]) || h[37]&!7!=0 ||
        h[38..].iter().any(|&v|v!=0) {return Err(Error::Unsupported);}
    let mut buf=[0u8;128]; let mut sum=0u8; let mut off=0;
    while off<n {
        let k=core::cmp::min(n-off,128) as usize;
        if !r(a+u64::from(off),&mut buf[..k]) {return Err(Error::Io);}
        for &v in &buf[..k] {sum=sum.wrapping_add(v);}
        off+=k as u32;
    }
    if sum!=0 {return Err(Error::Checksum);}
    let mut inv=Inventory{width:h[36]+1,flags:h[37],units:[None;8],reserved:[None;8]};
    let fits=|addr:u64| inv.width==64 || addr<(1u64<<inv.width);
    off=48;
    while off<n {
        if n-off<4 {return Err(Error::Format);}
        let p=a+u64::from(off);
        let tag=read::<4>(r,p)?;
        let len=u32::from(u16at(&tag,2));
        if len<4 || len>n-off {return Err(Error::Format);}
        match u16at(&tag,0) {
            0=>{
                if len<16 {return Err(Error::Format);}
                let b=read::<16>(r,p)?;
                // Legacy single-page register sets only. Newer Size encodings
                // are deliberately unsupported, not interpreted as reserved RAM.
                if b[4]&!1!=0 || b[5]!=0 {return Err(Error::Unsupported);}
                let segment=u16at(&b,6);
                let base=u64at(&b,8);
                if base==0 || base&4095!=0 || !fits(base|4095) {return Err(Error::Format);}
                let include_all=b[4]&1!=0;
                let count=scopes(r,p+16,len-16,false)?;
                if !include_all && count==0 {return Err(Error::Format);}
                if inv.units.iter().flatten().any(|u|u.base==base ||
                    (u.segment==segment && u.include_all && include_all)) {return Err(Error::Duplicate);}
                // Explicit units must precede catch-all for a segment.
                if !include_all && inv.units.iter().flatten().any(|u|u.segment==segment && u.include_all) {
                    return Err(Error::Format);
                }
                let slot=inv.units.iter_mut().find(|x|x.is_none()).ok_or(Error::Capacity)?;
                *slot=Some(Unit{segment,base,include_all,scopes:count});
            },
            1=>{
                if len<24 {return Err(Error::Format);}
                let b=read::<24>(r,p)?;
                if u16at(&b,4)!=0 {return Err(Error::Unsupported);}
                let segment=u16at(&b,6);
                let base=u64at(&b,8); let limit=u64at(&b,16);
                if base&4095!=0 || limit&4095!=4095 || base>limit || !fits(limit) ||
                    limit.checked_add(1).is_none() {return Err(Error::Format);}
                let count=scopes(r,p+24,len-24,true)?;
                if count==0 {return Err(Error::Format);}
                let slot=inv.reserved.iter_mut().find(|x|x.is_none()).ok_or(Error::Capacity)?;
                *slot=Some(Reserved{segment,base,limit,scopes:count});
            },
            _=>return Err(Error::Unsupported),
        }
        off+=len;
    }
    if inv.units[0].is_none() {return Err(Error::Missing);}
    for region in inv.reserved.iter().flatten() {
        if !inv.units.iter().flatten().any(|u|u.segment==region.segment) {return Err(Error::Format);}
    }
    Ok(inv)
}
/// Audit direct endpoint scopes in the already validated single-unit lab table.
/// No bridge traversal, aliases, interrupt scopes or requester authorization.
/// Unsupported paths are rejected rather than guessed.
pub(crate) fn direct_endpoints(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64,n:u32)
    ->Result<[bool;256]> {
    let inv=parse(r,a,n)?;
    if inv.units.iter().flatten().count()!=1 || inv.reserved.iter().any(Option::is_some)
        || inv.units[0].unwrap().segment!=0 {return Err(Error::Unsupported);}
    let mut endpoints=[false;256];
    let mut off=48;
    while off<n {
        let p=a+u64::from(off);
        let tag=read::<4>(r,p)?;
        let len=u32::from(u16at(&tag,2));
        if u16at(&tag,0)!=0 || len<16 || len>n-off{return Err(Error::Format);}
        let mut pos=16;
        while pos<len {
            if len-pos<8{return Err(Error::Format);}
            let h=read::<8>(r,p+u64::from(pos))?;
            if h[1]!=8 || h[5]!=0 || h[6]>31 || h[7]>7{return Err(Error::Unsupported);}
            match h[0] {
                1=>{
                    let rid=usize::from(h[6])*8+usize::from(h[7]);
                    if endpoints[rid]{return Err(Error::Duplicate);}
                    endpoints[rid]=true;
                },
                // Interrupt-only scopes do not establish PCI DMA coverage.
                3|4=>{},
                _=>return Err(Error::Unsupported),
            }
            pos+=8;
        }
        off+=len;
    }
    Ok(endpoints)
}
/// Resolve explicit scope paths against an observed, bounded PCI topology.
    /// This returns diagnostic membership only; a matching BDF is not proof
    /// of effective DMA coverage (requester aliases, ACS, platform exceptions).
    #[derive(Debug,PartialEq,Eq)]
    pub(crate) struct ScopeAudit {
        pub matched:usize,pub missing:usize,pub interrupt:usize,pub subtrees:usize,
        pub observed_unlisted:usize,pub include_all:bool,
    }
    pub(crate) fn audit_topology(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64,n:u32,
        topology:&crate::pci_topology::Topology)->Result<ScopeAudit>{
        let inv=parse(r,a,n)?;
        if inv.units.iter().flatten().count()!=1 || inv.reserved.iter().any(Option::is_some)
            || inv.units[0].unwrap().segment!=0{return Err(Error::Unsupported);}
        let mut audit=ScopeAudit{matched:0,missing:0,interrupt:0,subtrees:0,
            observed_unlisted:0,include_all:inv.units[0].unwrap().include_all};
        let mut listed=[false;128];let mut off=48;
        while off<n {
            let p=a+u64::from(off);let tag=read::<4>(r,p)?;
            let len=u32::from(u16at(&tag,2));
            if u16at(&tag,0)!=0 || len<16 || len>n-off{return Err(Error::Format);}
            let mut pos=16;
            while pos<len {
                if len-pos<8{return Err(Error::Format);}
                let h=read::<6>(r,p+u64::from(pos))?;
                let size=u32::from(h[1]);
                if size<8 || size>len-pos || (size-6)%2!=0{return Err(Error::Format);}
                if matches!(h[0],3|4){audit.interrupt+=1;pos+=size;continue;}
                if !matches!(h[0],1|2){return Err(Error::Unsupported);}
                let depth=((size-6)/2) as usize;
                if depth>16{return Err(Error::Capacity);}
                let mut path=[(0,0);16];
                for (i,pair) in path[..depth].iter_mut().enumerate(){
                    let v=read::<2>(r,p+u64::from(pos)+6+2*i as u64)?;
                    *pair=(v[0],v[1]);
                }
                let index=match topology.resolve(h[5],&path[..depth]){
                    Ok(i)=>i,
                    Err(crate::pci_topology::Error::Missing)=>{audit.missing+=1;pos+=size;continue;},
                    Err(_)=>return Err(Error::Format),
                };
                let node=topology.nodes[index].unwrap();
                if (h[0]==2)!=node.bridge.is_some(){return Err(Error::Format);}
                if h[0]==2{audit.subtrees+=1;}
                // Count a scoped bridge and observed descendants as diagnostic
                // membership only; reject overlapping explicit declarations.
                for (i,seen) in listed.iter_mut().enumerate().take(topology.count){
                    if i==index || (h[0]==2 && topology.descendant(i,node.bdf)){
                        if *seen{return Err(Error::Duplicate);}
                        *seen=true;audit.matched+=1;
                    }
                }
                pos+=size;
            }
            off+=len;
        }
        audit.observed_unlisted=topology.count-audit.matched;
        Ok(audit)
    }
/// Firmware-declared coverage for the sole segment-zero lab remapper.
/// INCLUDE_PCI_ALL covers the entire declared segment, not just enumerated
/// BDFs. Explicit scopes alone cannot establish that unseen requester IDs
/// are routed here. This is not a hardware routing or DMA isolation proof.
pub(crate) fn declared_requester_gate(a:&ScopeAudit,observed:usize)->Result<()>{
    if observed==0 || !a.include_all || a.missing!=0 ||
        a.matched.checked_add(a.observed_unlisted)!=Some(observed){
        return Err(Error::Unsupported);
    }
    Ok(())
}
/// Identity contract for a separately linked, controlled QEMU Q35+EDU
/// laboratory image. Never substitute this for production declared coverage.
/// No physical routing, alias or DMA isolation proof follows from PCI IDs.
/// The guest caller must additionally require its immutable fixture flag.
pub(crate) fn audit_q35_edu_fixture(a:&ScopeAudit,t:&crate::pci_topology::Topology)->Result<()>{
    audit_q35_edu_count(a,t,false)
}
/// Separate two-EDU fixture; never expands the single-EDU contract.
pub(crate) fn audit_q35_dual_edu_fixture(a:&ScopeAudit,t:&crate::pci_topology::Topology)->Result<()>{
    audit_q35_edu_count(a,t,true)
}
fn audit_q35_edu_count(a:&ScopeAudit,t:&crate::pci_topology::Topology,dual:bool)->Result<()>{
    const DEVICES:[(u8,u8,u16,u16);7]=[
        (0,0,0x8086,0x29c0),(1,0,0x1234,0x1111),(4,0,0x1234,0x11e8),
        (31,0,0x8086,0x2918),(31,2,0x8086,0x2922),(31,3,0x8086,0x2930),
        (5,0,0x1234,0x11e8),
    ];
    let count=if dual{7}else{6};
    if a.include_all || a.missing!=0 || a.subtrees!=0 || a.observed_unlisted!=0 ||
        a.matched!=count || t.count!=count || t.buses!=1{
        return Err(Error::Unsupported);
    }
    for &(device,function,vendor,product) in &DEVICES[..count]{
        let i=t.find(crate::pci_topology::Bdf{bus:0,device,function}).ok_or(Error::Missing)?;
        let n=t.nodes[i].ok_or(Error::Missing)?;
        if n.bridge.is_some() || n.info.vendor!=vendor || n.info.product!=product{
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn drhd(base:u64,flags:u8)->Vec<u8>{
        let mut b=vec![0;16]; b[2]=16;b[4]=flags;b[8..16].copy_from_slice(&base.to_le_bytes());b
    }
    fn rmrr(base:u64,limit:u64)->Vec<u8>{
        let mut b=vec![0;24];b[0]=1;b[2]=32;
        b[8..16].copy_from_slice(&base.to_le_bytes());b[16..24].copy_from_slice(&limit.to_le_bytes());
        b.extend_from_slice(&[1,8,0,0,0,0,2,0]);b
    }
    fn table(records:&[Vec<u8>])->Vec<u8>{
        let mut b=vec![0;48];b[..4].copy_from_slice(b"DMAR");b[8]=1;b[36]=38;
        for r in records {b.extend_from_slice(r);}
        let n=b.len() as u32;b[4..8].copy_from_slice(&n.to_le_bytes());
        b[9]=0u8.wrapping_sub(b.iter().fold(0u8,|s,v|s.wrapping_add(*v)));b
    }
    fn parse_bytes(b:&[u8])->Result<Inventory>{
        parse(&mut |a,o:&mut[u8]|match b.get(a as usize..a as usize+o.len()){
            Some(s)=>{o.copy_from_slice(s);true},None=>false},0,b.len() as u32)
    }
    #[test] fn inventory_and_reserved(){
        let t=parse_bytes(&table(&[drhd(0xfed90000,1),rmrr(0x200000,0x20ffff)])).unwrap();
        assert_eq!(t.width,39);assert_eq!(t.units[0].unwrap().base,0xfed90000);
        assert_eq!(t.reserved[0].unwrap().limit,0x20ffff);
    }
    #[test] fn rejects_checksum_and_every_truncation(){
        let b=table(&[drhd(0xfed90000,1),rmrr(0x200000,0x20ffff)]);
        for n in 0..b.len(){assert!(parse_bytes(&b[..n]).is_err());}
        let mut b=b;b[10]^=1;assert_eq!(parse_bytes(&b),Err(Error::Checksum));
    }
    #[test] fn invalid_units_and_duplicate(){
        for base in [0,0xfed90001,1<<40]{assert_eq!(parse_bytes(&table(&[drhd(base,1)])),Err(Error::Format));}
        assert_eq!(parse_bytes(&table(&[drhd(0xfed90000,1),drhd(0xfed91000,1)])),Err(Error::Duplicate));
        assert_eq!(parse_bytes(&table(&[drhd(0xfed90000,0)])),Err(Error::Format));
        assert_eq!(parse_bytes(&table(&[])),Err(Error::Missing));
    }
    #[test] fn invalid_reserved_and_scope(){
        for (base,limit) in [(0x200001,0x20ffff),(0x200000,0x20fffe),(0x210000,0x20ffff)] {
            assert_eq!(parse_bytes(&table(&[drhd(0xfed90000,1),rmrr(base,limit)])),Err(Error::Format));
        }
        for (i,v) in [(25,0),(25,7),(30,32),(31,8)] {
            let mut r=rmrr(0x200000,0x20ffff);r[i]=v;
            assert_eq!(parse_bytes(&table(&[drhd(0xfed90000,1),r])),Err(Error::Format));
        }
    }
    #[test] fn unknown_and_capacity_fail_closed(){
        assert_eq!(parse_bytes(&table(&[drhd(0xfed90000,1),vec![2,0,4,0]])),Err(Error::Unsupported));
        let mut rs=Vec::new();
        for i in 0..9u16 {let mut d=drhd(0xfed90000+u64::from(i)*4096,1);
            d[6..8].copy_from_slice(&i.to_le_bytes());rs.push(d);}
        assert_eq!(parse_bytes(&table(&rs)),Err(Error::Capacity));
    }
    fn scoped(scope:[u8;8])->Vec<u8>{
        let mut d=drhd(0xfed90000,0);d[2]=24;d.extend_from_slice(&scope);d
    }
    fn endpoints(b:&[u8])->Result<[bool;256]>{
        direct_endpoints(&mut |a,o:&mut[u8]|match b.get(a as usize..a as usize+o.len()){
            Some(s)=>{o.copy_from_slice(s);true},None=>false},0,b.len() as u32)
    }
    #[test] fn direct_endpoint_not_interrupt_scope(){
        let b=table(&[scoped([1,8,0,0,0,0,31,2])]);
        let e=endpoints(&b).unwrap();assert!(e[250]);assert_eq!(e.iter().filter(|&&v|v).count(),1);
        let b=table(&[scoped([3,8,0,0,1,0,31,2])]);
        assert!(!endpoints(&b).unwrap().iter().any(|&v|v));
    }
    #[test] fn unsupported_bridge_and_bus(){
        for scope in [[2,8,0,0,0,0,1,0],[1,8,0,0,0,1,1,0]]{
            assert_eq!(endpoints(&table(&[scoped(scope)])),Err(Error::Unsupported));
        }
    }
    #[test] fn duplicate_endpoint_rejected(){
        let mut d=scoped([1,8,0,0,0,0,1,0]);d[2]=32;
        d.extend_from_slice(&[1,8,0,0,0,0,1,0]);
        assert_eq!(endpoints(&table(&[d])),Err(Error::Duplicate));
    }
    fn topology_fixture(a:u32)->u32{
        let b=(a>>16) as u8;let d=((a>>11)&31) as u8;
        if (a>>8)&7!=0{return u32::MAX;}
        let bridge=(b,d)==(0,1);
        if !bridge && (b,d)!=(2,4){return u32::MAX;}
        match a&255{0=>0x12348086,4=>0,8=>if bridge{0x06040000}else{0x02000000},
            12=>if bridge{0x10000}else{0},0x18=>0x00020200,_=>panic!()}
    }
    fn audit(scopes:&[u8])->Result<ScopeAudit>{
        let mut d=drhd(0xfed90000,0);d.extend_from_slice(scopes);
        let len=d.len() as u16;d[2..4].copy_from_slice(&len.to_le_bytes());
        let b=table(&[d]);let t=crate::pci_topology::Topology::scan(topology_fixture).unwrap();
        audit_topology(&mut |a,o:&mut[u8]|match b.get(a as usize..a as usize+o.len()){
            Some(s)=>{o.copy_from_slice(s);true},None=>false},0,b.len() as u32,&t)
    }
    #[test]fn nested_scope_and_subtree(){
        let a=audit(&[1,10,0,0,0,0,1,0,4,0]).unwrap();
        assert_eq!((a.matched,a.missing,a.observed_unlisted),(1,0,1));
        let a=audit(&[2,8,0,0,0,0,1,0]).unwrap();
        assert_eq!((a.matched,a.subtrees,a.observed_unlisted),(2,1,0));
    }
    #[test]fn topology_scope_missing_and_overlap(){
        let a=audit(&[1,8,0,0,0,0,7,0,3,8,0,0,1,0,31,0]).unwrap();
        assert_eq!((a.matched,a.missing,a.interrupt),(0,1,1));
        assert_eq!(audit(&[2,8,0,0,0,0,1,0,1,10,0,0,0,0,1,0,4,0]),Err(Error::Duplicate));
        assert_eq!(audit(&[1,8,0,0,0,0,1,0]),Err(Error::Format));
    }
    #[test]fn declared_gate_requires_catch_all_even_with_full_inventory(){
        let mut a=ScopeAudit{matched:2,missing:0,interrupt:0,subtrees:1,observed_unlisted:0,include_all:false};
        assert_eq!(declared_requester_gate(&a,2),Err(Error::Unsupported));
        a.include_all=true;assert_eq!(declared_requester_gate(&a,2),Ok(()));
        a.missing=1;assert_eq!(declared_requester_gate(&a,2),Err(Error::Unsupported));
    }
    #[test]fn declared_gate_handles_unlisted_but_rejects_bad_counts(){
        let mut a=ScopeAudit{matched:0,missing:0,interrupt:1,subtrees:0,observed_unlisted:2,include_all:true};
        assert_eq!(declared_requester_gate(&a,2),Ok(()));
        assert!(declared_requester_gate(&a,0).is_err());
        assert!(declared_requester_gate(&a,3).is_err());
        a.matched=usize::MAX;assert!(declared_requester_gate(&a,2).is_err());
    }
    fn edu_fixture(a:u32)->u32{
        if (a>>16)&255!=0{return u32::MAX;}
        let (id,class,header)=match ((a>>11)&31,(a>>8)&7){
            (0,0)=>(0x29c08086,0x0600,0),
            (1,0)=>(0x11111234,0x0300,0),
            (4,0)=>(0x11e81234,0x00ff,0),
            (31,0)=>(0x29188086,0x0601,0x80),
            (31,2)=>(0x29228086,0x0106,0x80),
            (31,3)=>(0x29308086,0x0c05,0x80),
            _=>return u32::MAX,
        };
        match a&255{0=>id,4=>0,8=>class<<16,12=>header<<16,_=>panic!()}
    }
    fn edu_audit()->ScopeAudit{ScopeAudit{matched:6,missing:0,interrupt:1,subtrees:0,
        observed_unlisted:0,include_all:false}}
    #[test]fn q35_edu_fixture_exact_identity_only(){
        let t=crate::pci_topology::Topology::scan(edu_fixture).unwrap();
        assert_eq!(audit_q35_edu_fixture(&edu_audit(),&t),Ok(()));
        assert!(declared_requester_gate(&edu_audit(),t.count).is_err());
        let t=crate::pci_topology::Topology::scan(|a|if a==0x80002000{0x11111234}else{edu_fixture(a)}).unwrap();
        assert!(audit_q35_edu_fixture(&edu_audit(),&t).is_err());
    }
    #[test]fn q35_edu_fixture_rejects_incomplete_or_extra_scope(){
        let t=crate::pci_topology::Topology::scan(edu_fixture).unwrap();
        for a in [ScopeAudit{missing:1,..edu_audit()},ScopeAudit{matched:5,observed_unlisted:1,..edu_audit()},
            ScopeAudit{subtrees:1,..edu_audit()},ScopeAudit{include_all:true,..edu_audit()}]{
            assert!(audit_q35_edu_fixture(&a,&t).is_err());
        }
        let t=crate::pci_topology::Topology::scan(|a|if a&0xffffff00==0x80002000{u32::MAX}else{edu_fixture(a)}).unwrap();
        assert!(audit_q35_edu_fixture(&edu_audit(),&t).is_err());
    }
    fn dual_fixture(a:u32)->u32{
        if a&0xffffff00==0x80002800{
            match a&255{0=>0x11e81234,4=>0,8=>0x00ff0000,12=>0,_=>panic!()}
        }else{edu_fixture(a)}
    }
    #[test]fn dual_fixture_is_exact_and_disjoint_from_single(){
        let a=ScopeAudit{matched:7,..edu_audit()};
        let t=crate::pci_topology::Topology::scan(dual_fixture).unwrap();
        assert_eq!(audit_q35_dual_edu_fixture(&a,&t),Ok(()));
        assert!(audit_q35_edu_fixture(&a,&t).is_err());
        assert!(declared_requester_gate(&a,t.count).is_err());
        let single=crate::pci_topology::Topology::scan(edu_fixture).unwrap();
        assert!(audit_q35_dual_edu_fixture(&edu_audit(),&single).is_err());
        for b in [ScopeAudit{missing:1,..a},ScopeAudit{subtrees:1,..a},
            ScopeAudit{include_all:true,..a},ScopeAudit{observed_unlisted:1,..a}]{
            assert!(audit_q35_dual_edu_fixture(&b,&t).is_err());
        }
        let wrong=crate::pci_topology::Topology::scan(|v|if v==0x80002800{0x11111234}else{dual_fixture(v)}).unwrap();
        assert!(audit_q35_dual_edu_fixture(&a,&wrong).is_err());
    }
    #[test] fn unreadable_and_overflow(){
        assert_eq!(parse(&mut |_,_|false,0,48),Err(Error::Io));
        assert_eq!(parse(&mut |_,_|true,u64::MAX-10,48),Err(Error::Format));
    }
}
