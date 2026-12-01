//! Bounded ACPI discovery for the xAPIC laboratory, independent of physical I/O.
//! Firmware data is untrusted input. No allocation; reject unsupported topology.
const MAX_TABLE: u32 = 65536;
const MAX_ROOT_ENTRIES: u32 = 128;
pub(crate) const MAX_CPUS: usize = 4;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Topology {
    pub(crate) lapic: u64,
    pub(crate) ids: [u8; MAX_CPUS],
    pub(crate) count: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error { Io, Missing, Checksum, Format, Unsupported, Duplicate, Capacity }
type Result<T> = core::result::Result<T,Error>;
fn read<const N:usize>(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64)->Result<[u8;N]> {
    let mut b=[0;N];
    a.checked_add(N as u64).ok_or(Error::Format)?;
    if !r(a,&mut b) {return Err(Error::Io);}
    Ok(b)
}
fn u32at(b:&[u8],i:usize)->u32 {u32::from_le_bytes([b[i],b[i+1],b[i+2],b[i+3]])}
fn u64at(b:&[u8],i:usize)->u64 {u64::from(u32at(b,i))|(u64::from(u32at(b,i+4))<<32)}
fn sum(b:&[u8])->u8 {b.iter().fold(0u8,|s,v|s.wrapping_add(*v))}
fn checksum(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64,n:u32)->Result<()> {
    a.checked_add(u64::from(n)).ok_or(Error::Format)?;
    let mut buf=[0u8;256]; let mut offset=0; let mut s=0u8;
    while offset<n {
        let k=core::cmp::min(n-offset,256) as usize;
        if !r(a+u64::from(offset),&mut buf[..k]) {return Err(Error::Io);}
        s=s.wrapping_add(sum(&buf[..k])); offset+=k as u32;
    }
    if s!=0 {return Err(Error::Checksum);}
    Ok(())
}
fn scan(r:&mut impl FnMut(u64,&mut [u8])->bool,start:u64,end:u64)->Result<Option<u64>> {
    let mut a=start;
    while a.checked_add(20).is_some_and(|x|x<=end) {
        let b=read::<20>(r,a)?;
        if &b[..8]==b"RSD PTR " && sum(&b)==0 {return Ok(Some(a));}
        a+=16;
    }
    Ok(None)
}
fn header(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64)->Result<([u8;4],u32)> {
    if a==0 {return Err(Error::Format);}
    let h=read::<36>(r,a)?;
    let n=u32at(&h,4);
    if !(36..=MAX_TABLE).contains(&n) {return Err(Error::Format);}
    Ok(([h[0],h[1],h[2],h[3]],n))
}
pub(crate) fn find_table(r:&mut impl FnMut(u64,&mut [u8])->bool,wanted:&[u8;4])->Result<Option<(u64,u32)>> {
    let b=read::<2>(r,0x40e)?;
    let ebda=u64::from(u16::from_le_bytes(b))*16;
    let mut rsdp=None;
    if (0x80000..=0x9fc00).contains(&ebda) {rsdp=scan(r,ebda,ebda+1024)?;}
    let a=match rsdp {Some(a)=>a,None=>scan(r,0xe0000,0x100000)?.ok_or(Error::Missing)?};
    let p=read::<20>(r,a)?;
    if &p[..8]!=b"RSD PTR " || sum(&p)!=0 {return Err(Error::Checksum);}
    let (root,width)=if p[15]>=2 {
        let ext=read::<36>(r,a)?;
        let n=u32at(&ext,20);
        if !(36..=4096).contains(&n) {return Err(Error::Format);}
        checksum(r,a,n)?;
        let xsdt=u64at(&ext,24);
        if xsdt!=0 {(xsdt,8)} else {(u64::from(u32at(&p,16)),4)}
    } else {(u64::from(u32at(&p,16)),4)};
    let (sig,n)=header(r,root)?;
    if (width==8 && &sig!=b"XSDT") || (width==4 && &sig!=b"RSDT")
        || (n-36)%width!=0 || (n-36)/width>MAX_ROOT_ENTRIES {return Err(Error::Format);}
    checksum(r,root,n)?;
    let mut found=None;
    for i in 0..(n-36)/width {
        let entry=root+36+u64::from(i*width);
        let addr=if width==8 {u64::from_le_bytes(read::<8>(r,entry)?)} else {u64::from(u32::from_le_bytes(read::<4>(r,entry)?))};
        let (sig,len)=header(r,addr)?;
        if &sig==wanted {
            if found.is_some(){return Err(Error::Duplicate);}
            found=Some((addr,len));
        }
    }
    Ok(found)
}
pub(crate) fn discover(r:&mut impl FnMut(u64,&mut [u8])->bool,bsp:u8)->Result<Topology> {
    let (addr,n)=find_table(r,b"APIC")?.ok_or(Error::Missing)?;
    parse_madt(r,addr,n,bsp)
}
fn parse_madt(r:&mut impl FnMut(u64,&mut [u8])->bool,a:u64,n:u32,bsp:u8)->Result<Topology> {
    if n<44 || n>MAX_TABLE {return Err(Error::Format);}
    checksum(r,a,n)?;
    let h=read::<44>(r,a)?;
    let mut t=Topology{lapic:u64::from(u32at(&h,36)),ids:[0;MAX_CPUS],count:0};
    let mut override_seen=false;
    let mut off=44;
    while off<n {
        if n-off<2 {return Err(Error::Format);}
        let e=read::<2>(r,a+u64::from(off))?;
        let len=u32::from(e[1]);
        if len<2 || len>n-off {return Err(Error::Format);}
        match e[0] {
            0=>{
                if len!=8 {return Err(Error::Format);}
                let b=read::<8>(r,a+u64::from(off))?;
                if u32at(&b,4)&1!=0 {
                    let id=b[3];
                    if t.ids[..t.count].contains(&id) {return Err(Error::Duplicate);}
                    if t.count==MAX_CPUS {return Err(Error::Capacity);}
                    t.ids[t.count]=id; t.count+=1;
                }
            },
            5=>{
                if len!=12 || override_seen {return Err(Error::Format);}
                override_seen=true;
                let b=read::<12>(r,a+u64::from(off))?;
                t.lapic=u64at(&b,4);
            },
            9=>{
                if len!=16 {return Err(Error::Format);}
                let b=read::<16>(r,a+u64::from(off))?;
                if u32at(&b,8)&1!=0 {return Err(Error::Unsupported);}
            },
            _=>{},
        }
        off+=len;
    }
    if t.lapic!=0xfee00000 {return Err(Error::Unsupported);}
    let i=t.ids[..t.count].iter().position(|&id|id==bsp).ok_or(Error::Missing)?;
    t.ids.swap(0,i);
    Ok(t)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fix(b:&mut [u8],i:usize){b[i]=0;b[i]=0u8.wrapping_sub(sum(b));}
    fn madt(ids:&[u8])->Vec<u8>{
        let mut b=vec![0;44];
        b[..4].copy_from_slice(b"APIC");
        b[36..40].copy_from_slice(&0xfee00000u32.to_le_bytes());
        for (i,id) in ids.iter().enumerate(){b.extend_from_slice(&[0,8,i as u8,*id,1,0,0,0]);}
        let n=b.len() as u32;b[4..8].copy_from_slice(&n.to_le_bytes());fix(&mut b,9);b
    }
    fn parse(b:&[u8],bsp:u8)->Result<Topology>{
        parse_madt(&mut |a,o:&mut[u8]|match b.get(a as usize..a as usize+o.len()){Some(s)=>{o.copy_from_slice(s);true},None=>false},0,b.len() as u32,bsp)
    }
    #[test] fn sparse_ids_and_bsp_order(){let t=parse(&madt(&[7,19,3]),19).unwrap();assert_eq!(&t.ids[..t.count],&[19,7,3]);}
    #[test] fn duplicate_missing_and_capacity(){assert_eq!(parse(&madt(&[1,1]),1),Err(Error::Duplicate));assert_eq!(parse(&madt(&[1,2]),3),Err(Error::Missing));assert_eq!(parse(&madt(&[1,2,3,4,5]),1),Err(Error::Capacity));}
    #[test] fn checksum_and_bad_record(){let mut b=madt(&[0,1]);b[45]=0;assert_eq!(parse(&b,0),Err(Error::Checksum));fix(&mut b,9);assert_eq!(parse(&b,0),Err(Error::Format));}
    #[test] fn disabled_and_x2apic(){let mut b=madt(&[0,1]);b[56]=0;fix(&mut b,9);assert_eq!(parse(&b,0).unwrap().count,1);b.extend_from_slice(&[9,16,0,0,1,0,0,0,1,0,0,0,0,0,0,0]);fix(&mut b,9);assert_eq!(parse(&b,0),Err(Error::Unsupported));}
    #[test] fn discover_rsdt_and_reject_bad_checksum(){
        let mut mem=vec![0u8;0x110000];let rsdp=0xe0000;let root=0x100000;let apic=0x101000;
        let mut p=[0u8;20];p[..8].copy_from_slice(b"RSD PTR ");p[16..20].copy_from_slice(&(root as u32).to_le_bytes());fix(&mut p,8);
        mem[rsdp..rsdp+20].copy_from_slice(&p);
        let mut h=[0u8;40];h[..4].copy_from_slice(b"RSDT");h[4..8].copy_from_slice(&40u32.to_le_bytes());h[36..40].copy_from_slice(&(apic as u32).to_le_bytes());fix(&mut h,9);mem[root..root+40].copy_from_slice(&h);
        let b=madt(&[3,9]);mem[apic..apic+b.len()].copy_from_slice(&b);
        fn run(mem:&[u8])->Result<Topology>{discover(&mut |a,o:&mut[u8]|match mem.get(a as usize..a as usize+o.len()){Some(s)=>{o.copy_from_slice(s);true},None=>false},3)}
        assert_eq!(run(&mem).unwrap().ids[..2],[3,9]);mem[root+9]^=1;assert_eq!(run(&mem),Err(Error::Checksum));
    }
}

// G05A.6d.4 — PCI Firmware Specification, MCFG and ECAM. Narrow
// segment-zero, single-window profile; no AML or arbitrary MMIO access.
// The independently approved aperture must be reserved, non-RAM, disjoint
// from protected MMIO and mapped UC/R/NX by M. Firmware is not authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Ecam { base: u64, first: u8, last: u8 }

#[allow(dead_code)]
impl Ecam {
    pub(crate) fn discover(
        r: &mut impl FnMut(u64, &mut [u8]) -> bool,
        approved: impl FnOnce(u64, u64) -> bool,
    ) -> Result<Self> {
        let (a, n) = find_table(r, b"MCFG")?.ok_or(Error::Missing)?;
        if n != 60 { return Err(Error::Unsupported); }
        // Validate the same snapshot used for decoding, not a second read
        // after checksumming a potentially different firmware table.
        let table = read::<60>(r, a)?;
        Self::parse(&table, approved)
    }
    pub(crate) fn parse(b: &[u8; 60], approved: impl FnOnce(u64, u64) -> bool)
        -> Result<Self>
    {
        if &b[..4] != b"MCFG" || u32at(b, 4) != 60 || b[8] != 1 ||
            b[36..44].iter().any(|&v| v != 0) ||
            b[56..60].iter().any(|&v| v != 0)
        { return Err(Error::Format); }
        if sum(b) != 0 { return Err(Error::Checksum); }
        if b[52] != 0 || b[53] != 0 { return Err(Error::Unsupported); }
        let base = u64at(b, 44);
        let first = b[54];
        let last = b[55];
        // MCFG base corresponds to bus zero even for a nonzero start bus.
        // Narrow profile requires 256 MiB alignment, below 4 GiB.
        if base == 0 || base & 0x0fff_ffff != 0 || first > last {
            return Err(Error::Format);
        }
        let start = base.checked_add(u64::from(first) << 20).ok_or(Error::Format)?;
        let end = base.checked_add((u64::from(last) + 1) << 20).ok_or(Error::Format)?;
        if end > 0x1_0000_0000 || !approved(start, end) {
            return Err(Error::Unsupported);
        }
        Ok(Self { base, first, last })
    }
    pub(crate) fn address(self, bus: u8, device: u8, function: u8, reg: u16)
        -> Option<u64>
    {
        if !(self.first..=self.last).contains(&bus) || device >= 32 ||
            function >= 8 || reg > 0xffc || reg & 3 != 0 { return None; }
        self.base.checked_add((u64::from(bus) << 20) |
            (u64::from(device) << 15) | (u64::from(function) << 12) | u64::from(reg))
    }
    // A monitor-provided fallible read of a mapped aperture. No writes.
    // Identity and BME-clear snapshot rechecked around the capability walk.
    // Does not establish routing completeness or prove device quiescence.
    pub(crate) fn inspect_endpoint(
        self, bus: u8, device: u8, function: u8, expected_id: u32,
        mut read32: impl FnMut(u64) -> Option<u32>,
    ) -> Result<()> {
        if expected_id as u16 == 0 || expected_id as u16 == 0xffff {
            return Err(Error::Format);
        }
        let mut read = |reg| self.address(bus, device, function, reg).and_then(&mut read32);
        let id = read(0).ok_or(Error::Io)?;
        let command = read(4).ok_or(Error::Io)? as u16;
        let header = read(12).ok_or(Error::Io)?;
        if id != expected_id || command == u16::MAX || command & 4 != 0 ||
            header == u32::MAX || (header >> 16) & 0x7f != 0
        { return Err(Error::Unsupported); }
        crate::pci::check_extended_caps(&mut read).map_err(|_| Error::Unsupported)?;
        if read(0) != Some(id) || read(4).map(|v| v as u16) != Some(command) ||
            read(12) != Some(header) { return Err(Error::Io); }
        Ok(())
    }
}

#[cfg(test)]
mod ecam_tests {
    use super::*;
    fn fix(b: &mut [u8; 60]) { b[9] = 0; b[9] = 0u8.wrapping_sub(sum(b)); }
    fn table() -> [u8; 60] {
        let mut b = [0; 60];
        b[..4].copy_from_slice(b"MCFG"); b[4] = 60; b[8] = 1;
        b[44..52].copy_from_slice(&0xb000_0000u64.to_le_bytes());
        b[54] = 2; b[55] = 3; fix(&mut b); b
    }
    #[test]
    fn exact_window_and_bus_zero_base() {
        let e = Ecam::parse(&table(), |a,b| (a,b) == (0xb020_0000,0xb040_0000)).unwrap();
        assert_eq!(e.address(2,0,0,0), Some(0xb020_0000));
        assert_eq!(e.address(3,31,7,0xffc), Some(0xb03f_fffc));
        for (bus,dev,fun,reg) in [(1,0,0,0),(4,0,0,0),(2,32,0,0),
            (2,0,8,0),(2,0,0,0x1000),(2,0,0,1)] {
            assert_eq!(e.address(bus,dev,fun,reg), None);
        }
    }
    #[test]
    fn malformed_and_unapproved_apertures_fail_closed() {
        assert_eq!(Ecam::parse(&table(), |_,_| false), Err(Error::Unsupported));
        let mut b = table(); b[9] ^= 1;
        assert_eq!(Ecam::parse(&b, |_,_| panic!()), Err(Error::Checksum));
        for i in [36,56] { let mut b=table(); b[i]=1; fix(&mut b);
            assert_eq!(Ecam::parse(&b, |_,_| panic!()), Err(Error::Format)); }
        let mut b=table(); b[52]=1; fix(&mut b);
        assert_eq!(Ecam::parse(&b, |_,_| panic!()), Err(Error::Unsupported));
        let mut b=table(); b[54]=4; fix(&mut b);
        assert_eq!(Ecam::parse(&b, |_,_| panic!()), Err(Error::Format));
        let mut b=table(); b[44..52].copy_from_slice(&0xffff_ffff_f000_0000u64.to_le_bytes());
        fix(&mut b); assert!(Ecam::parse(&b, |_,_| panic!()).is_err());
    }
    #[test]
    fn endpoint_read_identity_and_capability_gate() {
        let e=Ecam::parse(&table(), |_,_| true).unwrap();
        let id=0x11e8_1234;
        let read=|a:u64| match a-0xb020_0000 {0=>Some(id),4|12|0x100=>Some(0),_=>None};
        assert_eq!(e.inspect_endpoint(2,0,0,id,read),Ok(()));
        assert_eq!(e.inspect_endpoint(2,0,0,id+1,read),Err(Error::Unsupported));
        assert_eq!(e.inspect_endpoint(2,0,0,id,|a| if a&0xfff==4 {Some(4)} else {read(a)}),Err(Error::Unsupported));
        assert_eq!(e.inspect_endpoint(2,0,0,id,|a| if a&0xfff==0x100 {Some(0x0001_000f)} else {read(a)}),Err(Error::Unsupported));
    }
    #[test]
    fn changed_endpoint_and_failed_read_refused() {
        let e=Ecam::parse(&table(), |_,_| true).unwrap();
        let mut reads=0;
        assert_eq!(e.inspect_endpoint(2,0,0,0x11e8_1234,|a| match a&0xfff {
            0=>{reads+=1;Some(if reads==1 {0x11e8_1234} else {0xffff_ffff})},
            4|12|0x100=>Some(0),_=>None
        }),Err(Error::Io));
        assert_eq!(e.inspect_endpoint(2,0,0,0x11e8_1234,|_| None),Err(Error::Io));
    }
}
