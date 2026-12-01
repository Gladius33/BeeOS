// Included only in the x86-64 bootstrap module.
// Fixed controlled test image, no general device assignment or arbitrary DMA.
static mut EDU_SOURCE:vtd_root::Table=vtd_root::Table::zero();
static mut EDU_DESTINATION:vtd_root::Table=vtd_root::Table::zero();
const EDU_SENTINEL:u64=0x5aa5_31c9_6e82_4df0;
const EDU_BUDGET:u32=10_000_000;
struct FixtureEdu{
    pair:edu::CanaryPair,bar:u64,node:pci_topology::Node,
    source:*mut u64,destination:*mut u64,
}
struct EduMmio(usize);
impl edu::Registers for EduMmio{
    fn read32(&mut self,o:usize)->u32{unsafe{core::ptr::read_volatile((self.0+o) as *const u32)}}
    fn read64(&mut self,o:usize)->u64{unsafe{core::ptr::read_volatile((self.0+o) as *const u64)}}
    fn write64(&mut self,o:usize,v:u64){unsafe{core::ptr::write_volatile((self.0+o) as *mut u64,v);}}
}
fn fixture_pci_read(address:u32)->u32{
    let value:u32;
    unsafe{
        asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
        asm!("in eax, dx",in("dx")0xcfcu16,out("eax")value,options(nostack,preserves_flags));
    }
    value
}
fn fixture_pci_write(address:u32,command:u16){
    unsafe{
        asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
        asm!("out dx, ax",in("dx")0xcfcu16,in("ax")command,options(nostack,preserves_flags));
    }
}
fn fixture_pci_scope<T>(op:impl FnOnce()->T)->T{
    let saved:u32;
    unsafe{asm!("in eax, dx",in("dx")0xcf8u16,out("eax")saved,options(nostack,preserves_flags));}
    let result=op();
    unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
    result
}
fn fixture_mmio<T>(map:&memory::MemoryMap<'_>,base:u64,span:u64,op:impl FnOnce(usize)->T)->Option<T>{
    if unsafe{bee_vtd_fixture()}!=1 || !protections_ok() || base&4095!=0 ||
        !((base==vtd::LAB_BASE && span==4096) ||
          ((0xc0000000..=0xfeb00000).contains(&base) && span==0x100000 && base&0xfffff==0)) ||
        !map.excludes_usable(base,span){return None;}
    let flags:u64;
    unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
    if flags&(1<<9)!=0 || unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0{return None;}
    let pat:u32;
    unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat,out("edx")_,options(nomem,nostack));}
    if pat>>24!=0{return None;}
    let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
    let va=0x200000usize;
    unsafe{
        if core::ptr::read_volatile(pte)!=0{return None;}
        asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));
        core::ptr::write_volatile(pte,base|3|8|16|(1u64<<63));
        asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
    }
    let result=op(va);
    unsafe{
        core::ptr::write_volatile(pte,0);
        asm!("invlpg [{}]; mfence; wbinvd; mfence",in(reg)va,options(nostack,preserves_flags));
        if core::ptr::read_volatile(pte)!=0{return None;}
    }
    if !protections_ok(){return None;}
    Some(result)
}
fn fixture_fault_empty(map:&memory::MemoryMap<'_>,enabled:bool)->bool{
    fixture_mmio(map,vtd::LAB_BASE,4096,|va|vtd_fault::require_empty(&mut VtdMmio(va),enabled).is_ok())==Some(true)
}
fn edu_pattern(i:usize)->u64{0xa5c3_2791_d4e8_6b0f^(i as u64)}
fn fixture_canary_check(f:&FixtureEdu,copied:bool)->bool{
    unsafe{(0..512).all(|i|{
        let wanted=if copied && i<8{edu_pattern(i)}else{EDU_SENTINEL};
        core::ptr::read_volatile(f.source.add(i))==edu_pattern(i) &&
            core::ptr::read_volatile(f.destination.add(i))==wanted
    })}
}
enum FixtureTransfer{RoundTrip,Store,Load}
fn fixture_edu_run(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,f:&FixtureEdu,op:FixtureTransfer)->bool{
    fixture_pci_scope(||{
        let result=fixture_mmio(map,f.bar,0x100000,|va|{
            let enabled=pci_topology::enable_edu_bus_master(f.node,f.bar,fixture_pci_read,fixture_pci_write).is_ok();
            let transferred=if enabled{
                let mut device=EduMmio(va);
                match op{
                    FixtureTransfer::RoundTrip=>
                        edu::transfer(&mut device,f.pair,edu::Direction::LoadSource,EDU_BUDGET).is_ok() &&
                        edu::transfer(&mut device,f.pair,edu::Direction::StoreDestination,EDU_BUDGET).is_ok(),
                    FixtureTransfer::Store=>edu::transfer(&mut device,f.pair,edu::Direction::StoreDestination,EDU_BUDGET).is_ok(),
                    FixtureTransfer::Load=>edu::transfer(&mut device,f.pair,edu::Direction::LoadSource,EDU_BUDGET).is_ok(),
                }
            }else{false};
            // Always attempt cleanup, even if enable readback or transfer failed.
            let disabled=pci_topology::disable_bus_master(f.node,fixture_pci_read,fixture_pci_write).is_ok();
            enabled && transferred && disabled
        });
        let stable=topology.verify_disabled(fixture_pci_read).is_ok();
        result==Some(true) && stable
    })
}
fn fixture_edu_control(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->Option<FixtureEdu>{
    if unsafe{bee_vtd_fixture()}!=1 || !fixture_fault_empty(map,false){return None;}
    let i=topology.find(pci_topology::Bdf{bus:0,device:4,function:0})?;
    let node=topology.nodes[i]?;
    let bar=fixture_pci_scope(||pci_topology::edu_bar(node,fixture_pci_read)).ok()?;
    if !map.excludes_usable(bar,0x100000){return None;}
    let source=core::ptr::addr_of_mut!(EDU_SOURCE).cast::<u64>();
    let destination=core::ptr::addr_of_mut!(EDU_DESTINATION).cast::<u64>();
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    let rp=core::ptr::addr_of!(VTD_ROOT) as u64;
    let cp=core::ptr::addr_of!(VTD_CONTEXT) as u64;
    let pair=edu::CanaryPair::new(source as u64,destination as u64).ok()?;
    if [source as u64,destination as u64].iter().any(|&p|p<data || p+4096>end ||
        !map.usable(p) || p==rp || p==cp){return None;}
    let f=FixtureEdu{pair,bar,node,source,destination};
    unsafe{for i in 0..512{
        core::ptr::write_volatile(source.add(i),edu_pattern(i));
        core::ptr::write_volatile(destination.add(i),EDU_SENTINEL);
    }}
    if !fixture_canary_check(&f,false) || !fixture_edu_run(map,topology,&f,FixtureTransfer::RoundTrip) ||
        !fixture_canary_check(&f,true) || !fixture_fault_empty(map,false){return None;}
    vtd_hex(b"BEE:EDU:BAR=",bar);
    vtd_hex(b"BEE:EDU:CONTROL_BYTES=",edu::CANARY_BYTES);
    Some(f)
}

fn fixture_edu_fault(map:&memory::MemoryMap<'_>,page:u64,direction:vtd_fault::Direction)->Option<vtd_fault::Fault>{
    fixture_mmio(map,vtd::LAB_BASE,4096,|va|
        vtd_fault::take_edu_denial(&mut VtdMmio(va),page,direction,1_000_000).ok()).flatten()
}
fn fixture_edu_denials(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,f:&FixtureEdu)->bool{
    if unsafe{bee_vtd_fixture()}!=1 || !fixture_canary_check(f,true) || !fixture_fault_empty(map,true){return false;}
    // The device SRAM contains the known positive-control source pattern.
    // Replace the destination with a different sentinel before the write.
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),EDU_SENTINEL);}}
    if !fixture_canary_check(f,false) ||
        !fixture_edu_run(map,topology,f,FixtureTransfer::Store) ||
        !fixture_canary_check(f,false){return false;}
    let Some(write)=fixture_edu_fault(map,f.destination as u64,vtd_fault::Direction::Write)else{return false;};
    vtd_hex(b"BEE:EDU:WRITE_FAULT_PA=",write.address);
    vtd_hex(b"BEE:EDU:WRITE_FAULT_SID=",u64::from(write.source));
    line(b"BEE:EDU:WRITE_DENIED");
    // A second independent request, after verified empty fault log.
    if !fixture_fault_empty(map,true) ||
        !fixture_edu_run(map,topology,f,FixtureTransfer::Load) ||
        !fixture_canary_check(f,false){return false;}
    let Some(read)=fixture_edu_fault(map,f.source as u64,vtd_fault::Direction::Read)else{return false;};
    vtd_hex(b"BEE:EDU:READ_FAULT_PA=",read.address);
    vtd_hex(b"BEE:EDU:READ_FAULT_SID=",u64::from(read.source));
    line(b"BEE:EDU:READ_DENIED");
    fixture_canary_check(f,false) && fixture_fault_empty(map,true)
}
