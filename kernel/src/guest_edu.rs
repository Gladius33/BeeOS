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
// Exact upper-half configuration write for the terminal Q35 MSI fixture.
// Keep the staging adapter unable to enable MSI. A future live owner must
// establish IRTE/IEC authority before calling this separate primitive.
#[allow(dead_code)]
fn fixture_msi_control_write(offset:u8, expected:u16, value:u16)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !(0x42..=0xfe).contains(&offset) ||
        offset&3!=2 || (expected^value)!=1 {return false;}
    // CF8/CFC is a shared selector/data pair. Refuse interruptible callers.
    let flags:u64;
    unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
    if flags&(1<<9)!=0{return false;}
    fixture_pci_scope(||{
    let mut cfg=GuestIrPci{device:4};
    let Ok(cap)=pci::MsiCapability::discover_with_enable(&mut cfg,0x11e81234,expected&1!=0)else{return false;};
    if cap.control_offset()!=offset{return false;}
    // Containment must not operate on a bus-mastering endpoint in this fixture.
    if fixture_pci_read(0x80002004)&4!=0{return false;}
    let Some(address)=pci_topology::address(pci_topology::Bdf{bus:0,device:4,function:0},offset-2)else{return false;};
    let header=fixture_pci_read(address);
    if header as u8!=5 || (header>>16) as u16!=expected{return false;}
    // No activation until the live IRTE owner is wired into this path.
    if value&1!=0{return false;}
    unsafe{
        asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
        asm!("out dx, ax",in("dx")0xcfeu16,in("ax")value,options(nostack,preserves_flags));
    }
    fixture_pci_read(address)==((header&0xffff)|(u32::from(value)<<16)) &&
        pci::MsiCapability::discover_with_enable(&mut cfg,0x11e81234,false)==Ok(cap) &&
        fixture_pci_read(0x80002004)&4==0 &&
        fixture_pci_read(address)==((header&0xffff)|(u32::from(value)<<16))
    }).unwrap_or(false)
}
fn fixture_pci_write(address:u32,command:u16){
    unsafe{
        asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
        asm!("out dx, ax",in("dx")0xcfcu16,in("ax")command,options(nostack,preserves_flags));
    }
}
fn fixture_pci_scope<T>(op:impl FnOnce()->T)->Option<T>{
    // Match the fixture MMIO contract: never enter with maskable interrupts enabled.
    let flags:u64;
    unsafe { asm!("pushfq; pop {}", out(reg) flags, options(preserves_flags)); }
    if flags & (1 << 9) != 0 { return None; }
    static BUSY:core::sync::atomic::AtomicBool=core::sync::atomic::AtomicBool::new(false);
    if BUSY.compare_exchange(false,true,core::sync::atomic::Ordering::Acquire,core::sync::atomic::Ordering::Relaxed).is_err(){return None;}
    struct Release;
    impl Drop for Release{fn drop(&mut self){BUSY.store(false,core::sync::atomic::Ordering::Release);}}
    let _release=Release;
    let saved:u32;
    unsafe{asm!("in eax, dx",in("dx")0xcf8u16,out("eax")saved,options(nostack,preserves_flags));}
    // Restore the shared selector before releasing the transaction lock.
    struct RestoreCf8(u32);
    impl Drop for RestoreCf8 {
        fn drop(&mut self) {
            // Restore under the same local interrupt exclusion as the normal path.
            unsafe { asm!("cli; out dx, eax", in("dx") 0xcf8u16, in("eax") self.0, options(nostack)); }
        }
    }
    let restore = RestoreCf8(saved);
    let result = op();
    // Contain a callback contract violation before restoring the shared selector.
    let callback_flags: u64;
    unsafe { asm!("pushfq; pop {}; cli", out(reg) callback_flags); }
    drop(restore);
    let observed: u32;
    unsafe { asm!("in eax, dx", in("dx") 0xcf8u16, out("eax") observed, options(nostack,preserves_flags)); }
    if observed != saved {
        // A failed selector restoration leaves shared configuration state untrusted.
        // Retain the lease permanently rather than admitting another transaction.
        core::mem::forget(_release);
        return None;
    }
    if callback_flags & (1 << 9) != 0 {
        return None;
    }
    Some(result)
}
fn fixture_mmio<T>(map:&memory::MemoryMap<'_>,base:u64,span:u64,op:impl FnOnce(usize)->T)->Option<T>{
    if !matches!(unsafe{bee_vtd_fixture()},1|2) || !protections_ok() || base&4095!=0 ||
        !((base==vtd::LAB_BASE && span==4096) ||
          ((0xc0000000..=0xfeb00000).contains(&base) && span==0x100000 && base&0xfffff==0)) ||
        !map.excludes_usable(base,span){return None;}
    let flags:u64;
    unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
    if flags&(1<<9)!=0 || unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0{return None;}
    let pat:u32;
    unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat,out("edx")_,options(nomem,nostack));}
    // PCD|PWT selects PAT entry 3 with the leaf PAT bit clear.
    // Require the complete entry to encode UC, not merely a cacheable type.
    if pat>>24!=0{return None;}
    // Serialize the shared scratch mapping across CPUs and reject re-entry.
    // This is a software fixture lock, not a hardware DMA drain witness.
    static MMIO_BUSY:core::sync::atomic::AtomicBool=core::sync::atomic::AtomicBool::new(false);
    if MMIO_BUSY.compare_exchange(false,true,core::sync::atomic::Ordering::Acquire,
        core::sync::atomic::Ordering::Relaxed).is_err(){return None;}
    struct ReleaseMmio;
    impl Drop for ReleaseMmio{
        fn drop(&mut self){MMIO_BUSY.store(false,core::sync::atomic::Ordering::Release);}
    }
    let _release_mmio=ReleaseMmio;
    let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
    let va=0x200000usize;
    unsafe{
        if core::ptr::read_volatile(pte)!=0{
            // An occupied scratch leaf without an owner is not safe to reuse.
            core::mem::forget(_release_mmio);
            return None;
        }
        asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));
        core::ptr::write_volatile(pte,base|3|8|16|(1u64<<63));
        asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
    }
    // Keep teardown inside the exclusive scratch lease, including unwind paths.
    // Local invalidation is not a remote TLB shootdown or DMA drain witness.
    struct ScratchMapping { pte: *mut u64, va: usize }
    impl Drop for ScratchMapping {
        fn drop(&mut self) {
            unsafe {
                // Keep teardown non-interruptible even on an unwind path.
                asm!("cli", options(nostack));
                core::ptr::write_volatile(self.pte, 0);
                asm!("invlpg [{}]; mfence; wbinvd; mfence",in(reg)self.va,options(nostack,preserves_flags));
            }
        }
    }
    let mapping = ScratchMapping { pte, va };
    // Verify the installed leaf before exposing the MMIO address. Ignore only
    // hardware-managed accessed/dirty bits; all address and permission bits
    // must still match the requested mapping.
    let expected = base | 3 | 8 | 16 | (1u64 << 63);
    if unsafe { core::ptr::read_volatile(pte) } & !((1u64 << 5) | (1u64 << 6)) != expected {
        drop(mapping);
        // Failed publication must not bypass the teardown quarantine policy.
        if unsafe { core::ptr::read_volatile(pte) } != 0 {
            core::mem::forget(_release_mmio);
        }
        return None;
    }
    let result=op(va);
    // Contain a callback that violates the interrupt contract before teardown.
    // CLI cannot undo interrupts already delivered during the callback.
    let callback_flags: u64;
    unsafe { asm!("pushfq; pop {}; cli", out(reg) callback_flags); }
    // Reject leaf drift during the callback as well as before exposure.
    // This is a local readback witness, not a remote shootdown guarantee.
    let intact = unsafe { core::ptr::read_volatile(pte) }
        & !((1u64 << 5) | (1u64 << 6)) == expected;
    drop(mapping);
    if unsafe { core::ptr::read_volatile(pte) } != 0 {
        // A failed teardown must not permit reuse of the scratch lease.
        core::mem::forget(_release_mmio);
        return None;
    }
    if callback_flags & (1 << 9) != 0 || !intact { return None; }
    // The callback must not leave maskable interrupts enabled while the
    // shared fixture lease is being released.
    let final_flags: u64;
    unsafe { asm!("pushfq; pop {}", out(reg) final_flags, options(preserves_flags)); }
    if final_flags & (1 << 9) != 0 { return None; }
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
enum FixtureTransfer{RoundTrip,Store,Load,SelectiveLoad,SelectiveStore,
    Probe(vtd_mapping::Plan,vtd_mapping::Probe,edu::Direction)}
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
                    FixtureTransfer::SelectiveLoad=>edu::transfer_selective(&mut device,edu::Direction::LoadSource,EDU_BUDGET).is_ok(),
                    FixtureTransfer::SelectiveStore=>edu::transfer_selective(&mut device,edu::Direction::StoreDestination,EDU_BUDGET).is_ok(),
                    FixtureTransfer::Probe(plan,probe,dir)=>edu::transfer_probe(&mut device,plan,probe,dir,EDU_BUDGET).is_ok(),
                }
            }else{false};
            // Always attempt cleanup, even if enable readback or transfer failed.
            let disabled=pci_topology::disable_bus_master(f.node,fixture_pci_read,fixture_pci_write).is_ok();
            enabled && transferred && disabled
        });
        let stable=topology.verify_disabled(fixture_pci_read).is_ok();
        result==Some(true) && stable
    }).unwrap_or(false)
}
fn fixture_edu_control(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->Option<FixtureEdu>{
    if unsafe{bee_vtd_fixture()}!=1 || !fixture_fault_empty(map,false){return None;}
    let i=topology.find(pci_topology::Bdf{bus:0,device:4,function:0})?;
    let node=topology.nodes[i]?;
    let bar=fixture_pci_scope(||pci_topology::edu_bar(node,fixture_pci_read))?.ok()?;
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

 // All pages remain statically pinned, including on failure. Only the exact
 // fixture path calls this after its deny-all control, with all BME bits clear.
static mut EDU_L3:vtd_root::Table=vtd_root::Table::zero();
static mut EDU_L2:vtd_root::Table=vtd_root::Table::zero();
static mut EDU_L1:vtd_root::Table=vtd_root::Table::zero();
fn fixture_edu_selective(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,f:&FixtureEdu)->bool{
    if unsafe{bee_vtd_fixture()}!=1 || !fixture_fault_empty(map,true) ||
        !fixture_canary_check(f,false) ||
        !fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false){return false;}
    let pages=[core::ptr::addr_of_mut!(VTD_ROOT) as u64,
        core::ptr::addr_of_mut!(VTD_CONTEXT) as u64,
        core::ptr::addr_of_mut!(EDU_L3) as u64,
        core::ptr::addr_of_mut!(EDU_L2) as u64,
        core::ptr::addr_of_mut!(EDU_L1) as u64,f.destination as u64];
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    if pages.iter().any(|&p|p<data || p+4096>end || !map.usable(p) || p==f.source as u64){return false;}
    let read=|p:u64,i:usize|unsafe{core::ptr::read_volatile((p as *const u64).add(i))};
    let write=|p:u64,i:usize,v:u64|unsafe{core::ptr::write_volatile((p as *mut u64).add(i),v)};
    let result=fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        use vtd_root::Registers;
        let mut r=VtdMmio(va);
        if r.read32(0x1c)!=(3<<30) || r.read64(0x20)!=pages[0]{return None;}
        let caps=vtd::decode(vtd::Registers{version:r.read32(0),cap:r.read64(8),
            ecap:r.read64(16),status:1<<30}).ok()?;
        let plan=vtd_mapping::Plan::new(pages,vtd_mapping::Rights::ReadWrite,
            caps.sagaw,caps.mgaw,caps.domains).ok()?;
        // Never overwrite live root/context entries or reuse a nonzero table.
        let pointer=vtd_root::context_pointer(pages[0],pages[1]).ok()?;
        if !(0..512).all(|i|read(pages[0],i)==vtd_root::expected_word(i,pointer) &&
            (1..5).all(|t|read(pages[t],i)==0)){return None;}
        for t in (2..5).rev(){for i in 0..512{write(pages[t],i,plan.word(t,i,false)?);}}
        if !plan.verify(false,read){return None;}
        // Publish the non-present context high word first, P bit last.
        write(pages[1],65,plan.word(1,65,true)?);
        unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
        write(pages[1],64,plan.word(1,64,true)?);
        unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
        if !plan.verify(true,read){return None;}
        vtd_root::invalidate_active_lab(&mut r,pages[0],1_000_000).ok()?;
        if !plan.verify(true,read){return None;}
        Some(plan)
    }).flatten();
    let Some(plan)=result else{return false;};
    if !fixture_fault_empty(map,true){return false;}
    // New pattern differs from the earlier physical-address positive control.
    // The device must load it through IOVA, then store after a CPU overwrite.
    let pattern=|i:usize|edu_pattern(i)^0xffff_0000_ffff_0000;
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),pattern(i));}}
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveLoad) ||
        !fixture_fault_empty(map,true) || !plan.verify(true,read){return false;}
    if !(0..512).all(|i|read(pages[5],i)==pattern(i) && read(f.source as u64,i)==edu_pattern(i)){return false;}
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),EDU_SENTINEL);}}
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveStore) ||
        !fixture_fault_empty(map,true) || !plan.verify(true,read){return false;}
    if !(0..512).all(|i|read(pages[5],i)==if i<8{pattern(i)}else{EDU_SENTINEL}) ||
        !(0..512).all(|i|read(f.source as u64,i)==edu_pattern(i)){return false;}
    // The successful positive transfer established the live context.
    // Probe both adjacent IOVAs, then each pinned translation table's
    // numerical address as an IOVA. All must fault at the page-walk
    // permission check, not at an absent context. No arbitrary targets.
    use vtd_mapping::Probe;
    for probe in [Probe::Lower,Probe::Upper,Probe::Table(0),Probe::Table(1),
        Probe::Table(2),Probe::Table(3),Probe::Table(4)]{
        for (dir,fault_dir) in [(edu::Direction::StoreDestination,vtd_fault::Direction::Write),
            (edu::Direction::LoadSource,vtd_fault::Direction::Read)]{
            if !fixture_fault_empty(map,true) || !plan.verify(true,read){
                line(b"BEE:EDU:SELECTIVE_PROBE_PRECHECK_REJECT");return false;}
            if !fixture_edu_run(map,topology,f,FixtureTransfer::Probe(plan,probe,dir)){
                line(b"BEE:EDU:SELECTIVE_PROBE_COMMAND_REJECT");return false;}
            let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
                let mut regs=VtdMmio(va);
                let result=vtd_fault::take_edu_selective_denial(&mut regs,plan,probe,fault_dir,1_000_000);
                if let Err(e)=result{
                    line(match e{
                        vtd_fault::Error::Profile=>b"BEE:EDU:PROBE_FAULT_PROFILE",
                        vtd_fault::Error::State=>b"BEE:EDU:PROBE_FAULT_STATE",
                        vtd_fault::Error::Foreign=>b"BEE:EDU:PROBE_FAULT_FOREIGN",
                        vtd_fault::Error::Overflow=>b"BEE:EDU:PROBE_FAULT_OVERFLOW",
                        vtd_fault::Error::Unstable=>b"BEE:EDU:PROBE_FAULT_UNSTABLE",
                        vtd_fault::Error::Timeout=>b"BEE:EDU:PROBE_FAULT_TIMEOUT",
                        vtd_fault::Error::Clear=>b"BEE:EDU:PROBE_FAULT_CLEAR",
                    });
                    if let Ok(Some((low,high)))=vtd_fault::diagnostic(&mut regs){
                        vtd_hex(b"BEE:EDU:PROBE_FAULT_LOW=",low);
                        vtd_hex(b"BEE:EDU:PROBE_FAULT_HIGH=",high);
                    }
                }
                result.ok()
            }).flatten();
            let Some(fault)=fault else{return false;};
            if !plan.verify(true,read){line(b"BEE:EDU:PROBE_TABLE_REJECT");return false;}
            if !fixture_fault_empty(map,true){line(b"BEE:EDU:PROBE_LOG_REJECT");return false;}
            if !(0..512).all(|i|read(pages[5],i)==if i<8{pattern(i)}else{EDU_SENTINEL}) ||
                !(0..512).all(|i|read(f.source as u64,i)==edu_pattern(i)){
                line(b"BEE:EDU:PROBE_CANARY_REJECT");return false;}
            vtd_hex(if fault_dir==vtd_fault::Direction::Write{b"BEE:EDU:SELECTIVE_WRITE_DENIED="}
                else{b"BEE:EDU:SELECTIVE_READ_DENIED="},fault.address);
        }
    }
    line(b"BEE:EDU:SELECTIVE_DENIALS:PASS");
    // Prime the exact mapping again immediately before revocation. A fresh
    // pattern plus independent readback prevents a stale SRAM result from
    // substituting for a successful current translation.
    let prime=|i:usize|edu_pattern(i)^0x1357_9bdf_2468_ace0;
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),prime(i));}}
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveLoad) ||
        !fixture_fault_empty(map,true) || !plan.verify(true,read) ||
        !(0..512).all(|i|read(pages[5],i)==prime(i)){return false;}
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),EDU_SENTINEL);}}
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveStore) ||
        !fixture_fault_empty(map,true) || !plan.verify(true,read) ||
        !(0..512).all(|i|read(pages[5],i)==if i<8{prime(i)}else{EDU_SENTINEL}) ||
        !(0..512).all(|i|read(f.source as u64,i)==edu_pattern(i)){return false;}
    line(b"BEE:EDU:REVOKE_PRIME:PASS");
    // Unpublish even on the successful terminal path; do not recycle.
    // This is a static cleanup witness, not a drain/reuse qualification.
    write(pages[1],64,0);
    unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
    write(pages[1],65,0);
    unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
    if !plan.verify(false,read) ||
        fixture_mmio(map,vtd::LAB_BASE,4096,|va|
            vtd_root::invalidate_active_lab(&mut VtdMmio(va),pages[0],1_000_000).is_ok())!=Some(true) ||
        !plan.verify(false,read) || !fixture_fault_empty(map,true){return false;}
    // Do not reclaim any page. Reissue the old, just-cached IOVA after
    // both invalidations and require exact absent-context faults.
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),EDU_SENTINEL);}}
    for (op,dir) in [(FixtureTransfer::SelectiveStore,vtd_fault::Direction::Write),
        (FixtureTransfer::SelectiveLoad,vtd_fault::Direction::Read)]{
        if !fixture_fault_empty(map,true) || !plan.verify(false,read) ||
            !fixture_edu_run(map,topology,f,op){return false;}
        let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
            vtd_fault::take_edu_revoked(&mut VtdMmio(va),dir,1_000_000).ok()).flatten();
        let Some(fault)=fault else{return false;};
        if !plan.verify(false,read) || !fixture_fault_empty(map,true) ||
            !fixture_canary_check(f,false){return false;}
        vtd_hex(if dir==vtd_fault::Direction::Write{b"BEE:EDU:REVOKED_WRITE_IOVA="}
            else{b"BEE:EDU:REVOKED_READ_IOVA="},fault.address);
    }
    line(b"BEE:EDU:REVOKED_IOVA:PASS");
    if !fixture_edu_rights(map,topology,f,pages,plan){return false;}
    vtd_hex(b"BEE:EDU:SELECTIVE_IOVA=",vtd_mapping::IOVA);
    vtd_hex(b"BEE:EDU:SELECTIVE_PA=",pages[5]);
    vtd_hex(b"BEE:EDU:SELECTIVE_BYTES=",edu::CANARY_BYTES);
    true
}

// Same statically pinned frame and tables; no allocator handoff or reuse.
// Each rights change is made with an absent context after acknowledged
// invalidation. The exact fixed Q35/EDU fixture remains the sole caller.
fn fixture_edu_rights(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    f:&FixtureEdu,pages:[u64;6],old:vtd_mapping::Plan)->bool{
    use vtd_mapping::Rights;
    if unsafe{bee_vtd_fixture()}!=1{return false;}
    let read=|p:u64,i:usize|unsafe{core::ptr::read_volatile((p as *const u64).add(i))};
    let write=|p:u64,i:usize,v:u64|unsafe{core::ptr::write_volatile((p as *mut u64).add(i),v)};
    let invalidate=||fixture_mmio(map,vtd::LAB_BASE,4096,|va|
        vtd_root::invalidate_active_lab(&mut VtdMmio(va),pages[0],1_000_000).is_ok())==Some(true);
    let stable=||fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false) &&
        fixture_fault_empty(map,true);
    let flush=||unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));};
    let publish=|previous:vtd_mapping::Plan,next:vtd_mapping::Plan|->bool{
        if !stable() || !previous.verify(false,read){return false;}
        write(pages[4],0,next.word(4,0,false).unwrap());
        if !next.verify(false,read){return false;}
        write(pages[1],65,next.word(1,65,true).unwrap());flush();
        write(pages[1],64,next.word(1,64,true).unwrap());flush();
        next.verify(true,read) && invalidate() && next.verify(true,read) && stable()
    };
    let unpublish=|plan:vtd_mapping::Plan|->bool{
        if !stable() || !plan.verify(true,read){return false;}
        write(pages[1],64,0);flush();write(pages[1],65,0);flush();
        plan.verify(false,read) && invalidate() && plan.verify(false,read) && stable()
    };
    let ro=old.with_rights(Rights::Read);
    let wo=old.with_rights(Rights::Write);
    let pattern=|i:usize|edu_pattern(i)^0x9246_1ab3_5678_def0;
    let source_ok=|| (0..512).all(|i|read(f.source as u64,i)==edu_pattern(i));
    if !publish(old,ro){line(b"BEE:EDU:RIGHTS_RO_PUBLISH_REJECT");return false;}
    line(b"BEE:EDU:RIGHTS_RO_PUBLISHED");
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),pattern(i));}}
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveLoad) ||
        !stable() || !ro.verify(true,read) || !source_ok() ||
        !(0..512).all(|i|read(pages[5],i)==pattern(i)){
        line(b"BEE:EDU:RIGHTS_RO_LOAD_REJECT");return false;}
    line(b"BEE:EDU:RIGHTS_RO_LOAD_DONE");
    unsafe{for i in 0..512{core::ptr::write_volatile(f.destination.add(i),EDU_SENTINEL);}}
    let permission_fault=|plan:vtd_mapping::Plan,dir:vtd_fault::Direction|->bool{
        fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
            let mut r=VtdMmio(va);
            let result=vtd_fault::take_edu_rights_denial(&mut r,plan,dir,1_000_000);
            if let Err(e)=result{
                line(match e{
                    vtd_fault::Error::Profile=>b"BEE:EDU:RIGHTS_FAULT_PROFILE",
                    vtd_fault::Error::State=>b"BEE:EDU:RIGHTS_FAULT_STATE",
                    vtd_fault::Error::Foreign=>b"BEE:EDU:RIGHTS_FAULT_FOREIGN",
                    vtd_fault::Error::Overflow=>b"BEE:EDU:RIGHTS_FAULT_OVERFLOW",
                    vtd_fault::Error::Unstable=>b"BEE:EDU:RIGHTS_FAULT_UNSTABLE",
                    vtd_fault::Error::Timeout=>b"BEE:EDU:RIGHTS_FAULT_TIMEOUT",
                    vtd_fault::Error::Clear=>b"BEE:EDU:RIGHTS_FAULT_CLEAR",
                });
                if let Ok(Some((low,high)))=vtd_fault::diagnostic(&mut r){
                    vtd_hex(b"BEE:EDU:RIGHTS_FAULT_LOW=",low);vtd_hex(b"BEE:EDU:RIGHTS_FAULT_HIGH=",high);
                }
            }
            result.is_ok()
        })==Some(true)
    };
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveStore){
        line(b"BEE:EDU:RIGHTS_RO_STORE_COMMAND_REJECT");return false;}
    // QEMU may reject an access on a cached permission without emitting
    // a fresh FRCD record. The warm write must still leave all bytes intact.
    // If a record exists, validate it exactly; foreign records are fatal.
    let warm=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
        vtd_fault::diagnostic(&mut VtdMmio(va))).and_then(Result::ok);
    match warm{
        Some(Some(_))=>{if !permission_fault(ro,vtd_fault::Direction::Write){return false;}},
        Some(None)=>{line(b"BEE:EDU:RIGHTS_WARM_NO_RECORD");},
        None=>return false,
    }
    if !stable() || !ro.verify(true,read) || !fixture_canary_check(f,false){return false;}
    line(b"BEE:EDU:RIGHTS_WARM_WRITE_INTEGRITY:PASS");
    // Invalidate without changing the mapping, then require a fresh exact
    // second-level permission fault. Never substitute integrity for FRCD.
    if !invalidate() || !stable() || !ro.verify(true,read) ||
        !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveStore) ||
        !permission_fault(ro,vtd_fault::Direction::Write){return false;}
    if !stable() || !ro.verify(true,read) || !fixture_canary_check(f,false){
        line(b"BEE:EDU:RIGHTS_RO_CANARY_REJECT");return false;}
    if !unpublish(ro){line(b"BEE:EDU:RIGHTS_RO_UNPUBLISH_REJECT");return false;}
    line(b"BEE:EDU:READ_ONLY_WRITE_DENIED");
    if !publish(ro,wo){line(b"BEE:EDU:RIGHTS_WO_PUBLISH_REJECT");return false;}
    // The device SRAM must still hold the fresh pattern loaded under RO.
    // The subsequent successful WO store proves the earlier RO load.
    if !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveStore) ||
        !stable() || !wo.verify(true,read) || !source_ok() ||
        !(0..512).all(|i|read(pages[5],i)==if i<8{pattern(i)}else{EDU_SENTINEL}){
        line(b"BEE:EDU:RIGHTS_WO_STORE_REJECT");return false;}
    line(b"BEE:EDU:READ_ONLY_LOAD_PASS");
    line(b"BEE:EDU:WRITE_ONLY_STORE_PASS");
    // Require a cold denied read with exact independent FRCD evidence.
    if !invalidate() || !stable() || !wo.verify(true,read) ||
        !fixture_edu_run(map,topology,f,FixtureTransfer::SelectiveLoad){
        line(b"BEE:EDU:RIGHTS_WO_LOAD_COMMAND_REJECT");return false;}
    if !permission_fault(wo,vtd_fault::Direction::Read) ||
        !stable() || !wo.verify(true,read) || !source_ok() ||
        !(0..512).all(|i|read(pages[5],i)==if i<8{pattern(i)}else{EDU_SENTINEL}) ||
        !unpublish(wo){return false;}
    line(b"BEE:EDU:WRITE_ONLY_READ_DENIED");
    line(b"BEE:EDU:RIGHTS_MATRIX:PASS");
    true
}

 // Separate control pages remain pinned for the lifetime of the dual fixture.
static mut DUAL_SOURCE_B:vtd_root::Table=vtd_root::Table::zero();
static mut DUAL_DEST_B:vtd_root::Table=vtd_root::Table::zero();
// All dual transfers are serialized with a fresh disabled-topology/BAR
// witness before enabling exactly one requester. Never an ordinary driver API.
fn fixture_dual_run(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    bars:[u64;2],d:usize,op:impl FnOnce(&mut EduMmio)->bool)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || d>=2 ||
        bars.iter().any(|&b|!map.excludes_usable(b,0x100000)){return false;}
    let Some(i)=topology.find(pci_topology::Bdf{bus:0,device:4+d as u8,function:0})else{return false;};
    let Some(node)=topology.nodes[i]else{return false;};
    fixture_pci_scope(||{
        let transferred=fixture_mmio(map,bars[d],0x100000,|va|{
            let enabled=pci_topology::enable_dual_edu_bus_master(topology,d,bars,fixture_pci_read,fixture_pci_write).is_ok();
            let completed=enabled && op(&mut EduMmio(va));
            let disabled=pci_topology::disable_bus_master(node,fixture_pci_read,fixture_pci_write).is_ok();
            enabled && completed && disabled
        });
        let stable=pci_topology::dual_edu_bars(topology,fixture_pci_read)==Ok(bars);
        transferred==Some(true) && stable
    }).unwrap_or(false)
}
fn dual_pages()->[u64;4]{
    [core::ptr::addr_of_mut!(EDU_SOURCE) as u64,
        core::ptr::addr_of_mut!(EDU_DESTINATION) as u64,
        core::ptr::addr_of_mut!(DUAL_SOURCE_B) as u64,
        core::ptr::addr_of_mut!(DUAL_DEST_B) as u64]
}
fn dual_pattern(d:usize,i:usize)->u64{
    edu_pattern(i)^if d==0{0x1111_2222_3333_4444}else{0xaaaa_bbbb_cccc_dddd}
}
fn dual_read(p:u64,i:usize)->u64{unsafe{core::ptr::read_volatile((p as *const u64).add(i))}}
fn dual_write(p:u64,i:usize,v:u64){unsafe{core::ptr::write_volatile((p as *mut u64).add(i),v)}}
fn dual_pages_valid(map:&memory::MemoryMap<'_>,pages:[u64;4])->bool{
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    let rp=core::ptr::addr_of!(VTD_ROOT) as u64;
    let cp=core::ptr::addr_of!(VTD_CONTEXT) as u64;
    pages.iter().enumerate().all(|(i,&p)|p&4095==0 && p>=data && p+4096<=end &&
        map.usable(p) && p!=rp && p!=cp && !pages[..i].contains(&p))
}
fn dual_canaries(pages:[u64;4],mask:u8)->bool{
    (0..2).all(|d|(0..512).all(|i|
        dual_read(pages[2*d],i)==dual_pattern(d,i) &&
        dual_read(pages[2*d+1],i)==if mask&(1<<d)!=0 && i<8{dual_pattern(d,i)}else{EDU_SENTINEL}))
}
fn fixture_dual_controls(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !fixture_fault_empty(map,false){return false;}
    let Some(Ok(bars))=fixture_pci_scope(||pci_topology::dual_edu_bars(topology,fixture_pci_read))else{return false;};
    let pages=dual_pages();
    if !dual_pages_valid(map,pages) || bars.iter().any(|&b|!map.excludes_usable(b,0x100000)){return false;}
    let Ok(a)=edu::CanaryPair::new(pages[0],pages[1])else{return false;};
    let Ok(b)=edu::CanaryPair::new(pages[2],pages[3])else{return false;};
    let pairs=[a,b];
    for d in 0..2{for i in 0..512{dual_write(pages[2*d],i,dual_pattern(d,i));dual_write(pages[2*d+1],i,EDU_SENTINEL);}}
    if !dual_canaries(pages,0){return false;}
    for d in 0..2{
        if !fixture_dual_run(map,topology,bars,d,|device|
            edu::transfer(device,pairs[d],edu::Direction::LoadSource,EDU_BUDGET).is_ok() &&
            edu::transfer(device,pairs[d],edu::Direction::StoreDestination,EDU_BUDGET).is_ok()) ||
            !dual_canaries(pages,(1u8<<(d+1))-1) || !fixture_fault_empty(map,false){return false;}
        vtd_hex(b"BEE:VTD:DUAL:CONTROL_SID=",0x20+8*d as u64);
        vtd_hex(b"BEE:VTD:DUAL:CONTROL_BAR=",bars[d]);
        vtd_hex(b"BEE:VTD:DUAL:CONTROL_BYTES=",edu::CANARY_BYTES);
    }
    dual_canaries(pages,3)
}
fn dual_deny_all_tables()->bool{
    let rp=core::ptr::addr_of!(VTD_ROOT) as u64;
    let cp=core::ptr::addr_of!(VTD_CONTEXT) as u64;
    let Ok(pointer)=vtd_root::context_pointer(rp,cp)else{return false;};
    (0..512).all(|i|dual_read(rp,i)==vtd_root::expected_word(i,pointer) && dual_read(cp,i)==0)
}
fn fixture_dual_denials(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !fixture_fault_empty(map,true) || !dual_deny_all_tables(){return false;}
    let Some(Ok(bars))=fixture_pci_scope(||pci_topology::dual_edu_bars(topology,fixture_pci_read))else{return false;};
    let pages=dual_pages();
    if !dual_pages_valid(map,pages) || !dual_canaries(pages,3){return false;}
    for d in 0..2{for i in 0..512{dual_write(pages[2*d+1],i,EDU_SENTINEL);}}
    for (d,requester) in [vtd_fault::DualRequester::A,vtd_fault::DualRequester::B].into_iter().enumerate(){
        for (dir,fault_dir) in [(edu::Direction::StoreDestination,vtd_fault::Direction::Write),
            (edu::Direction::LoadSource,vtd_fault::Direction::Read)]{
            if !dual_canaries(pages,0) || !dual_deny_all_tables() || !fixture_fault_empty(map,true) ||
                !fixture_dual_run(map,topology,bars,d,|device|edu::transfer_selective(device,dir,EDU_BUDGET).is_ok()){
                return false;
            }
            let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
                vtd_fault::take_dual_unmapped(&mut VtdMmio(va),requester,fault_dir,1_000_000).ok()).flatten();
            let Some(fault)=fault else{return false;};
            if !dual_canaries(pages,0) || !dual_deny_all_tables() || !fixture_fault_empty(map,true){return false;}
            vtd_hex(if fault_dir==vtd_fault::Direction::Write{b"BEE:VTD:DUAL:WRITE_DENIED_SID="}
                else{b"BEE:VTD:DUAL:READ_DENIED_SID="},u64::from(fault.source));
            vtd_hex(b"BEE:VTD:DUAL:DENIED_IOVA=",fault.address);
        }
    }
    true
}

 // Fixed dual-laboratory allocation. Reuse A's lower-table storage from
 // the mutually exclusive single fixture. Never return pages to allocator.
static mut DUAL_L3_B:vtd_root::Table=vtd_root::Table::zero();
static mut DUAL_L2_B:vtd_root::Table=vtd_root::Table::zero();
static mut DUAL_L1_B:vtd_root::Table=vtd_root::Table::zero();
struct DualGuestAccess{regs:VtdMmio,root:u64}
impl vtd_mapping::DualTableAccess for DualGuestAccess{
    fn read(&mut self,pa:u64,index:usize)->u64{dual_read(pa,index)}
    fn write(&mut self,pa:u64,index:usize,value:u64){dual_write(pa,index,value)}
    fn synchronize(&mut self)->bool{
        unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
        true
    }
    fn invalidate(&mut self)->bool{
        vtd_root::invalidate_active_lab(&mut self.regs,self.root,1_000_000).is_ok()
    }
}
fn dual_translation_pages()->[u64;10]{
    let p=dual_pages();
    [core::ptr::addr_of_mut!(VTD_ROOT) as u64,core::ptr::addr_of_mut!(VTD_CONTEXT) as u64,
     core::ptr::addr_of_mut!(EDU_L3) as u64,core::ptr::addr_of_mut!(EDU_L2) as u64,
     core::ptr::addr_of_mut!(EDU_L1) as u64,p[1],
     core::ptr::addr_of_mut!(DUAL_L3_B) as u64,core::ptr::addr_of_mut!(DUAL_L2_B) as u64,
     core::ptr::addr_of_mut!(DUAL_L1_B) as u64,p[3]]
}
fn dual_transition(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    bars:[u64;2],plan:&vtd_mapping::DualPlan,from:u8,to:u8)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !fixture_fault_empty(map,true) ||
        fixture_pci_scope(||pci_topology::dual_edu_bars(topology,fixture_pci_read))!=Some(Ok(bars)){return false;}
    let root=dual_translation_pages()[0];
    fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        use vtd_root::Registers;
        let mut a=DualGuestAccess{regs:VtdMmio(va),root};
        a.regs.read32(0x1c)==3<<30 && a.regs.read64(0x20)==root &&
            plan.transition(&mut a,from,to).is_ok()
    })==Some(true) && fixture_fault_empty(map,true)
}
fn dual_selected_pattern(d:usize,i:usize,epoch:u8)->u64{
    dual_pattern(d,i)^0x963c_725a_c581_0fed^(u64::from(epoch)*0x0101_0101_0101_0101)
}
fn dual_selected_canaries(p:[u64;4],states:[u8;2])->bool{
    (0..2).all(|d|(0..512).all(|i|
        dual_read(p[2*d],i)==dual_pattern(d,i) &&
        dual_read(p[2*d+1],i)==match states[d]{
            0=>EDU_SENTINEL,
            7=>0,
            1|3|5=>dual_selected_pattern(d,i,(states[d]-1)/2),
            2|4|6 if i<8=>dual_selected_pattern(d,i,(states[d]-2)/2),
            2|4|6=>EDU_SENTINEL,
            _=>!EDU_SENTINEL,
        }))
}
fn dual_selected_roundtrip(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    bars:[u64;2],plan:&vtd_mapping::DualPlan,mask:u8,d:usize,epoch:u8,states:&mut [u8;2])->bool{
    if d>=2 || epoch>2 || mask&(1<<d)==0 || !plan.verify(mask,dual_read) ||
        !dual_selected_canaries(dual_pages(),*states) || !fixture_fault_empty(map,true){return false;}
    let p=dual_pages();
    for i in 0..512{dual_write(p[2*d+1],i,dual_selected_pattern(d,i,epoch));}
    states[d]=2*epoch+1;
    if !fixture_dual_run(map,topology,bars,d,|dev|
        edu::transfer_selective(dev,edu::Direction::LoadSource,EDU_BUDGET).is_ok()) ||
        !plan.verify(mask,dual_read) || !fixture_fault_empty(map,true) ||
        !dual_selected_canaries(p,*states){return false;}
    for i in 0..512{dual_write(p[2*d+1],i,EDU_SENTINEL);}
    states[d]=0;
    if !fixture_dual_run(map,topology,bars,d,|dev|
        edu::transfer_selective(dev,edu::Direction::StoreDestination,EDU_BUDGET).is_ok()){return false;}
    states[d]=2*epoch+2;
    plan.verify(mask,dual_read) && fixture_fault_empty(map,true) && dual_selected_canaries(p,*states)
}
/// Both commands must be observed in flight: after B's RUN acknowledgement
/// A must still report RUN, without any intervening write to A's command.
/// A/B BARs are independently guarded. No context writes while BME is set.
fn dual_overlapping_commands(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    bars:[u64;2],plan:&vtd_mapping::DualPlan,dir:edu::Direction)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !plan.verify(3,dual_read) ||
        !fixture_fault_empty(map,true) || bars.iter().any(|&b|!map.excludes_usable(b,0x100000)){
        return false;
    }
    let Some(a)=topology.find(pci_topology::Bdf{bus:0,device:4,function:0}).and_then(|i|topology.nodes[i])else{return false;};
    let Some(b)=topology.find(pci_topology::Bdf{bus:0,device:5,function:0}).and_then(|i|topology.nodes[i])else{return false;};
    let success=fixture_pci_scope(||{
        let enabled=pci_topology::enable_dual_pair(topology,bars,fixture_pci_read,fixture_pci_write).is_ok();
        let result=if enabled{
            (||{
                // Revalidate both requester identities and the live plan before
                // each scratch remap; a Pending token alone is not authority.
                let authorized = || pci_topology::verify_dual_pair(topology,bars,fixture_pci_read).is_ok()
                    && plan.verify(3,dual_read);
                // A failed post-start observation must not authorize the peer command.
                // Recheck after each command while the scratch lease is still held.
                if !authorized(){return None;}
                let x=fixture_mmio(map,bars[0],0x100000,|va|
                    if authorized(){edu::start_selective(&mut EduMmio(va),dir).ok().filter(|_|authorized())}else{None}).flatten()?;
                let y=fixture_mmio(map,bars[1],0x100000,|va|
                    if authorized(){edu::start_selective(&mut EduMmio(va),dir).ok().filter(|_|authorized())}else{None}).flatten()?;
                if fixture_mmio(map,bars[0],0x100000,|va|authorized() && x.running(&mut EduMmio(va)) && authorized())!=Some(true){
                    return None;
                }
                // Refuse the normal context transition before any table writes
                // while both bus master enables are still asserted.
                if dual_transition(map,topology,bars,plan,3,2) ||
                    !authorized(){
                    return None;
                }
                if fixture_mmio(map,bars[0],0x100000,|va|authorized() && x.finish(&mut EduMmio(va),EDU_BUDGET).is_ok() && authorized())!=Some(true) ||
                    fixture_mmio(map,bars[1],0x100000,|va|authorized() && y.finish(&mut EduMmio(va),EDU_BUDGET).is_ok() && authorized())!=Some(true){
                    return None;
                }
                Some(())
            })().is_some()
        }else{false};
        let off_a=pci_topology::disable_bus_master(a,fixture_pci_read,fixture_pci_write).is_ok();
        let off_b=pci_topology::disable_bus_master(b,fixture_pci_read,fixture_pci_write).is_ok();
        result && off_a && off_b && pci_topology::dual_edu_bars(topology,fixture_pci_read)==Ok(bars)
    }).unwrap_or(false);
    success && plan.verify(3,dual_read) && fixture_fault_empty(map,true)
}
fn fixture_dual_selective(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !dual_deny_all_tables() || !fixture_fault_empty(map,true){return false;}
    let Some(Ok(bars))=fixture_pci_scope(||pci_topology::dual_edu_bars(topology,fixture_pci_read))else{return false;};
    let p=dual_pages();let pages=dual_translation_pages();
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    if !dual_pages_valid(map,p) || !dual_canaries(p,0) ||
        pages.iter().any(|&a|a<data || a.checked_add(4096).is_none_or(|b|b>end) ||
            !map.usable(a) || a==p[0] || a==p[2]){return false;}
    let plan=fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        use vtd_root::Registers;
        let mut a=DualGuestAccess{regs:VtdMmio(va),root:pages[0]};
        if a.regs.read32(0x1c)!=3<<30 || a.regs.read64(0x20)!=pages[0]{return None;}
        let caps=vtd::decode(vtd::Registers{version:a.regs.read32(0),cap:a.regs.read64(8),
            ecap:a.regs.read64(16),status:1<<30}).ok()?;
        let plan=vtd_mapping::DualPlan::new(pages,[vtd_mapping::Rights::ReadWrite;2],
            caps.sagaw,caps.mgaw,caps.domains).ok()?;
        plan.prepare(&mut a).ok()?;
        Some(plan)
    }).flatten();
    let Some(plan)=plan else{return false;};
    if !dual_transition(map,topology,bars,&plan,0,1) ||
        !dual_transition(map,topology,bars,&plan,1,3){return false;}
    line(b"BEE:VTD:DUAL:PUBLISHED_PASS");
    let mut states=[0;2];
    for d in 0..2{
        if !dual_selected_roundtrip(map,topology,bars,&plan,3,d,0,&mut states){return false;}
        vtd_hex(b"BEE:VTD:DUAL:SELECTED_SID=",0x20+8*d as u64);
        vtd_hex(b"BEE:VTD:DUAL:SELECTED_PA=",p[2*d+1]);
        vtd_hex(b"BEE:VTD:DUAL:SELECTED_IOVA=",vtd_mapping::IOVA);
        vtd_hex(b"BEE:VTD:DUAL:SELECTED_BYTES=",edu::CANARY_BYTES);
    }
    line(b"BEE:VTD:DUAL:SELECTED_PASS");
    // Two distinct new patterns, overlapping LOAD commands then overlapping
    // STORE commands. Verify all four pages before and after each batch.
    for d in 0..2{for i in 0..512{dual_write(p[2*d+1],i,dual_selected_pattern(d,i,2));}}
    states=[5,5];
    if !dual_selected_canaries(p,states) ||
        !dual_overlapping_commands(map,topology,bars,&plan,edu::Direction::LoadSource) ||
        !dual_selected_canaries(p,states){return false;}
    line(b"BEE:VTD:DUAL:OVERLAP_LOAD_PASS");
    for d in 0..2{for i in 0..512{dual_write(p[2*d+1],i,EDU_SENTINEL);}}
    states=[0,0];
    if !dual_selected_canaries(p,states) ||
        !dual_overlapping_commands(map,topology,bars,&plan,edu::Direction::StoreDestination){return false;}
    states=[6,6];
    if !dual_selected_canaries(p,states){return false;}
    line(b"BEE:VTD:DUAL:OVERLAP_STORE_PASS");
    line(b"BEE:VTD:DUAL:BUSY_REVOKE_REFUSED");
    // Both contexts are active. A numerical physical address from the
    // other domain must not become an implicit identity mapping.
    for (d,requester) in [vtd_fault::DualRequester::A,vtd_fault::DualRequester::B].into_iter().enumerate(){
        for (dir,fault_dir) in [(edu::Direction::StoreDestination,vtd_fault::Direction::Write),
            (edu::Direction::LoadSource,vtd_fault::Direction::Read)]{
            if !plan.verify(3,dual_read) || !fixture_fault_empty(map,true) ||
                !dual_selected_canaries(p,states) ||
                !fixture_dual_run(map,topology,bars,d,|dev|
                    edu::transfer_dual_peer(dev,&plan,d,dir,EDU_BUDGET).is_ok()){return false;}
            let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
                vtd_fault::take_dual_peer_denial(&mut VtdMmio(va),&plan,requester,fault_dir,1_000_000).ok()).flatten();
            let Some(fault)=fault else{return false;};
            if !plan.verify(3,dual_read) || !fixture_fault_empty(map,true) ||
                !dual_selected_canaries(p,states){return false;}
            vtd_hex(if fault_dir==vtd_fault::Direction::Write{b"BEE:VTD:DUAL:PEER_WRITE_SID="}
                else{b"BEE:VTD:DUAL:PEER_READ_SID="},u64::from(fault.source));
            vtd_hex(b"BEE:VTD:DUAL:PEER_DENIED_IOVA=",fault.address);
        }
    }
    line(b"BEE:VTD:DUAL:PEER_DENIAL_PASS");
    // Re-prime A after the negative probes so its SRAM contains a known
    // fresh pattern and the exact IOVA has recently been translated.
    if !dual_selected_roundtrip(map,topology,bars,&plan,3,0,1,&mut states) ||
        !dual_transition(map,topology,bars,&plan,3,2){return false;}
    for i in 0..512{dual_write(p[1],i,EDU_SENTINEL);}
    states[0]=0;
    if !dual_revoked_probe(map,topology,bars,&plan,2,0,&states){return false;}
    // B remains mapped and gets a distinct new positive challenge while A
    // remains absent. No claim about uninterrupted in-flight traffic.
    if !dual_selected_roundtrip(map,topology,bars,&plan,2,1,1,&mut states){return false;}
    vtd_hex(b"BEE:VTD:DUAL:PEER_SURVIVOR_SID=",0x28);
    // Remove B after its fresh positive challenge and verify both directions.
    if !dual_transition(map,topology,bars,&plan,2,0){return false;}
    for i in 0..512{dual_write(p[3],i,EDU_SENTINEL);}
    states[1]=0;
    if !dual_revoked_probe(map,topology,bars,&plan,0,1,&states){return false;}
    line(b"BEE:VTD:DUAL:INDEPENDENT_REVOKE_PASS");
    // Static reassignment only: all pages are permanently pinned. Require
    // both supported drain requests, acknowledged context removal, idle
    // devices (verified in the completed transfers) and BME clear.
    if !plan.verify(0,dual_read) || !dual_selected_canaries(p,states) ||
        !fixture_fault_empty(map,true) ||
        fixture_pci_scope(||pci_topology::dual_edu_bars(topology,fixture_pci_read))!=Some(Ok(bars)){return false;}
    if fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        use vtd_root::Registers;
        let mut r=VtdMmio(va);
        r.read32(0x1c)==3<<30 && r.read64(0x20)==pages[0] &&
            r.read64(8)&(3<<54)==3<<54 &&
            vtd_root::invalidate_active_lab(&mut r,pages[0],1_000_000)
                .is_ok_and(|w|w.read_drain_requested && w.write_drain_requested)
    })!=Some(true){return false;}
    // Scrub every word, flush and independently read back before publication.
    for i in 0..512{dual_write(p[1],i,0);}
    unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
    states[0]=7;
    if !dual_selected_canaries(p,states) || !plan.verify(0,dual_read) ||
        !fixture_fault_empty(map,true){return false;}
    line(b"BEE:VTD:DUAL:REUSE_SCRUB_PASS");
    if !dual_transition(map,topology,bars,&plan,0,1) ||
        !dual_selected_roundtrip(map,topology,bars,&plan,1,0,2,&mut states){
        return false;
    }
    vtd_hex(b"BEE:VTD:DUAL:REASSIGNED_PA=",p[1]);
    line(b"BEE:VTD:DUAL:REASSIGN_PASS");
    if !dual_transition(map,topology,bars,&plan,1,0){return false;}
    for i in 0..512{dual_write(p[1],i,0);}
    unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}
    states[0]=7;
    // The just-reassigned IOVA must fault again in both directions.
    for (dir,fault_dir) in [(edu::Direction::StoreDestination,vtd_fault::Direction::Write),
        (edu::Direction::LoadSource,vtd_fault::Direction::Read)]{
        if !plan.verify(0,dual_read) || !dual_selected_canaries(p,states) ||
            !fixture_fault_empty(map,true) ||
            !fixture_dual_run(map,topology,bars,0,|dev|edu::transfer_selective(dev,dir,EDU_BUDGET).is_ok()){
            return false;
        }
        let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
            vtd_fault::take_dual_unmapped(&mut VtdMmio(va),vtd_fault::DualRequester::A,
                fault_dir,1_000_000).ok()).flatten();
        if fault.is_none() || !plan.verify(0,dual_read) || !dual_selected_canaries(p,states) ||
            !fixture_fault_empty(map,true){return false;}
        vtd_hex(if fault_dir==vtd_fault::Direction::Write{b"BEE:VTD:DUAL:REUSE_WRITE_DENIED="}
            else{b"BEE:VTD:DUAL:REUSE_READ_DENIED="},vtd_mapping::IOVA);
    }
    line(b"BEE:VTD:DUAL:REUSE_REVOKE_PASS");
    plan.verify(0,dual_read) && dual_selected_canaries(p,states)
}
fn dual_revoked_probe(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology,
    bars:[u64;2],plan:&vtd_mapping::DualPlan,mask:u8,d:usize,states:&[u8;2])->bool{
    if d>=2 || mask&(1<<d)!=0 || states[d]!=0{return false;}
    let requester=if d==0{vtd_fault::DualRequester::A}else{vtd_fault::DualRequester::B};
    for (dir,fault_dir) in [(edu::Direction::StoreDestination,vtd_fault::Direction::Write),
        (edu::Direction::LoadSource,vtd_fault::Direction::Read)]{
        if !plan.verify(mask,dual_read) || !fixture_fault_empty(map,true) ||
            !dual_selected_canaries(dual_pages(),*states) ||
            !fixture_dual_run(map,topology,bars,d,|dev|
                edu::transfer_selective(dev,dir,EDU_BUDGET).is_ok()){return false;}
        let fault=fixture_mmio(map,vtd::LAB_BASE,4096,|va|
            vtd_fault::take_dual_unmapped(&mut VtdMmio(va),requester,fault_dir,1_000_000).ok()).flatten();
        let Some(fault)=fault else{return false;};
        if !plan.verify(mask,dual_read) || !fixture_fault_empty(map,true) ||
            !dual_selected_canaries(dual_pages(),*states){return false;}
        vtd_hex(if fault_dir==vtd_fault::Direction::Write{b"BEE:VTD:DUAL:REVOKED_WRITE_SID="}
            else{b"BEE:VTD:DUAL:REVOKED_READ_SID="},u64::from(fault.source));
        vtd_hex(b"BEE:VTD:DUAL:REVOKED_IOVA=",fault.address);
        vtd_hex(b"BEE:VTD:DUAL:REVOKED_MASK=",u64::from(mask));
    }
    true
}

// G05A.6d.10: terminal dual-laboratory QI acknowledgement only.
// All DMA contexts have already been unpublished and invalidated; no
// subsequent register invalidation, device enabling or ordinary boot.
// This static queue remains pinned even on failure. No IR is enabled.
static mut QI_LAB_QUEUE:vtd_root::Table=vtd_root::Table::zero();
fn fixture_qi_activation(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !fixture_fault_empty(map,true) ||
        !fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false){return false;}
    let pages=dual_translation_pages();
    let queue=core::ptr::addr_of_mut!(QI_LAB_QUEUE) as u64;
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    if queue&4095!=0 || queue<data || queue.checked_add(4096).is_none_or(|x|x>end) ||
        !map.usable(queue) || pages.contains(&queue) || dual_pages().contains(&queue){return false;}
    let absent=|| (0..512).all(|i|dual_read(pages[1],i)==0 && dual_read(queue,i)==0);
    if !absent(){return false;}
    let success=fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        use vtd_root::Registers;
        let mut r=VtdMmio(va);
        if r.read32(0x1c)!=3<<30 || r.read64(0x20)!=pages[0]{return false;}
        let mut a=vtd_root::QiActivation::new();
        match a.enable_q35(&mut r,pages[0],queue,1_000_000,absent){
            Ok(())=>a.active(),
            Err(e)=>{line(match e{
                vtd_root::QiEnableError::Address=>b"BEE:QI:ADDRESS",
                vtd_root::QiEnableError::Profile=>b"BEE:QI:PROFILE",
                vtd_root::QiEnableError::State=>b"BEE:QI:STATE",
                vtd_root::QiEnableError::Memory=>b"BEE:QI:MEMORY",
                vtd_root::QiEnableError::Readback=>b"BEE:QI:READBACK",
                vtd_root::QiEnableError::Timeout=>b"BEE:QI:TIMEOUT",
            });false}
        }
    })==Some(true);
    success && absent() && fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false)
        && protections_ok()
}

// Terminal Q35 hardware witness. Queue and completion page are distinct
// from every fixture frame, remain pinned and are never exposed to DMA.
static mut QI_LAB_STATUS:vtd_root::Table=vtd_root::Table::zero();
// Terminal deny-all interrupt remapping witness; QEMU fixture only.
static mut IR_LAB_TABLE:vtd_root::Table=vtd_root::Table::zero();
struct GuestQiMemory{queue:u64,status:u64}
impl vtd_root::QiMemory for GuestQiMemory{
    fn read_word(&mut self,o:u16)->Option<u64>{
        if o>=4096 || o&7!=0{return None;}
        Some(dual_read(self.queue,usize::from(o/8)))
    }
    fn write_word(&mut self,o:u16,v:u64)->bool{
        if o>=4096 || o&7!=0{return false;}
        dual_write(self.queue,usize::from(o/8),v);true
    }
    fn read_status(&mut self)->Option<u32>{Some(unsafe{core::ptr::read_volatile(self.status as *const u32)})}
    fn write_status(&mut self,v:u32)->bool{unsafe{core::ptr::write_volatile(self.status as *mut u32,v);}true}
    fn synchronize(&mut self)->bool{unsafe{asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));}true}
}
// Terminal Q35 fixture: only slot 1, exact source 00:04.0; no endpoint
// is armed or triggered. The QI producer remains the sole ring owner.
struct GuestIrTable<'a>{
    table:u64,context:u64,root:u64,queue:u64,regs:&'a mut VtdMmio,
    producer:&'a mut vtd_root::QiProducer,memory:&'a mut GuestQiMemory,
    topology:&'a pci_topology::Topology,nonce:u32,
}
impl vtd_mapping::IrTableAccess for GuestIrTable<'_>{
    fn masked_and_owned(&mut self,slot:u16)->bool{
        use vtd_root::Registers;
        slot==1 && self.regs.read32(0x1c)==((3<<30)|(1<<26)|(1<<25)|(1<<24)) &&
            self.regs.read64(0x20)==self.root && self.regs.read64(0x90)==self.queue &&
            self.regs.read64(0xb8)==self.table|7 && self.regs.read32(0x34)==0 &&
            (0..512).all(|i|dual_read(self.context,i)==0 && (i==2||i==3||dual_read(self.table,i)==0)) &&
            fixture_pci_scope(||{
                if self.topology.verify_disabled(fixture_pci_read).is_err(){return false;}
                for device in [4,5]{
                    let mut cfg=GuestIrPci{device};
                    if pci::MsiCapability::discover(&mut cfg,0x11e81234).is_err(){return false;}
                }
                true
            }).unwrap_or(false)
    }
    fn read_entry(&mut self,slot:u16)->Option<(u64,u64)>{
        if slot!=1{return None;}Some((dual_read(self.table,2),dual_read(self.table,3)))
    }
    fn write_word(&mut self,slot:u16,high:bool,value:u64)->bool{
        if slot!=1{return false;}dual_write(self.table,2+usize::from(high),value);true
    }
    fn synchronize(&mut self)->bool{
        use vtd_root::QiMemory;self.memory.synchronize()
    }
    fn invalidate_iec(&mut self)->bool{
        let Some(next)=self.nonce.checked_add(1)else{return false;};
        if self.producer.submit(self.regs,self.memory,(3<<30)|(1<<26)|(1<<25)|(1<<24),1_000_000)!=Ok(next){return false;}
        self.nonce=next;true
    }
}
// Read-only PCI config adapter used to establish disabled MSI on both
// endpoints before touching IRTEs. No configuration writes in this lot.
struct GuestIrPci{device:u8}
impl pci::MsiConfig for GuestIrPci{
    fn read(&mut self,offset:u8)->Option<u32>{
        pci_topology::address(pci_topology::Bdf{bus:0,device:self.device,function:0},offset).map(fixture_pci_read)
    }
    fn write32(&mut self,_:u8,_:u32)->bool{false}
    fn write16(&mut self,_:u8,_:u16)->bool{false}
}
// Q35 terminal fixture only. Fixed requester 00:04.0; only conventional
// MSI address/data writes, never MSI Enable or PCI command/status.
struct GuestMsiStage;
impl pci::MsiConfig for GuestMsiStage{
    fn read(&mut self,offset:u8)->Option<u32>{
        pci_topology::address(pci_topology::Bdf{bus:0,device:4,function:0},offset).map(fixture_pci_read)
    }
    fn write32(&mut self,offset:u8,value:u32)->bool{
        if !(0x44..=0xfc).contains(&offset)||offset&3!=0{return false;}
        let Some(address)=pci_topology::address(pci_topology::Bdf{bus:0,device:4,function:0},offset)else{return false;};
        unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
            asm!("out dx, eax",in("dx")0xcfcu16,in("eax")value,options(nostack,preserves_flags));}
        true
    }
    fn write16(&mut self,offset:u8,value:u16)->bool{
        if !(0x44..=0xfc).contains(&offset)||offset&3!=0{return false;}
        let Some(address)=pci_topology::address(pci_topology::Bdf{bus:0,device:4,function:0},offset)else{return false;};
        fixture_pci_write(address,value);true
    }
}
fn fixture_msi_stage(topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2{return false;}
    fixture_pci_scope(||{
        let owned=||topology.verify_disabled(fixture_pci_read).is_ok();
        if !owned(){return false;}
        let mut c=GuestMsiStage;
        let Ok(cap)=pci::MsiCapability::discover(&mut c,0x11e81234)else{return false;};
        let Ok(msg)=pci::RemapMsi::new(1,256,1,0x20,0x20)else{return false;};
        if cap.stage(&mut c,0x11e81234,msg,owned).is_err(){return false;}
        pci::MsiCapability::discover(&mut c,0x11e81234)==Ok(cap) && owned()
    }).unwrap_or(false)
}
fn fixture_qi_completion(map:&memory::MemoryMap<'_>,topology:&pci_topology::Topology)->bool{
    if unsafe{bee_vtd_fixture()}!=2 || !fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false){return false;}
    let pages=dual_translation_pages();
    let queue=core::ptr::addr_of_mut!(QI_LAB_QUEUE) as u64;
    let status=core::ptr::addr_of_mut!(QI_LAB_STATUS) as u64;
    let data=core::ptr::addr_of!(__data_start) as u64;
    let end=core::ptr::addr_of!(__bss_end) as u64;
    if status&4095!=0 || status<data || status.checked_add(4096).is_none_or(|x|x>end) ||
        !map.usable(status) || pages.contains(&status) || dual_pages().contains(&status) ||
        status==queue || !(0..512).all(|i|dual_read(status,i)==0 && dual_read(pages[1],i)==0 && dual_read(queue,i)==0){return false;}
    let table=core::ptr::addr_of_mut!(IR_LAB_TABLE) as u64;
    if table&4095!=0 || table<data || table.checked_add(4096).is_none_or(|x|x>end) ||
        !map.usable(table) || pages.contains(&table) || dual_pages().contains(&table) ||
        table==queue || table==status || !(0..512).all(|i|dual_read(table,i)==0){return false;}
    let Some(mut producer)=vtd_root::QiProducer::new(pages[0],queue,status)else{return false;};
    let mut m=GuestQiMemory{queue,status};
    let ok=fixture_mmio(map,vtd::LAB_BASE,4096,|va|{
        let mut r=VtdMmio(va);
        for n in 1..=129{
            match producer.submit(&mut r,&mut m,(3<<30)|(1<<26),1_000_000){
                Ok(v) if v==n=>{},
                e=>{use vtd_root::Registers;
                    vtd_hex(b"BEE:QI:FAIL_NONCE=",u64::from(n));
                    vtd_hex(b"BEE:QI:FAIL_GSTS=",u64::from(r.read32(0x1c)));
                    vtd_hex(b"BEE:QI:FAIL_FSTS=",u64::from(r.read32(0x34)));
                    vtd_hex(b"BEE:QI:FAIL_IQA=",r.read64(0x90));
                    vtd_hex(b"BEE:QI:FAIL_IQH=",r.read64(0x80));
                    vtd_hex(b"BEE:QI:FAIL_IQT=",r.read64(0x88));
                    vtd_hex(b"BEE:QI:FAIL_ROOT=",r.read64(0x20));
                    line(match e{
                    Err(vtd_root::QiSubmitError::State)=>b"BEE:QI:SUBMIT_STATE",
                    Err(vtd_root::QiSubmitError::Memory)=>b"BEE:QI:SUBMIT_MEMORY",
                    Err(vtd_root::QiSubmitError::Timeout)=>b"BEE:QI:SUBMIT_TIMEOUT",
                    Err(vtd_root::QiSubmitError::Foreign)=>b"BEE:QI:SUBMIT_FOREIGN",
                    _=>b"BEE:QI:SUBMIT_OTHER",
                });return false;}
            }
        }
        line(b"BEE:QI:COMPLETION_PASS");
        let absent=|| (0..512).all(|i|dual_read(table,i)==0 && dual_read(pages[1],i)==0) &&
            fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false);
        let mut activation=vtd_mapping::IrActivation::new();
        // Keep the original producer and its monotonic nonce across activation.
        // No endpoint is enabled and no IRTE is present.
        let result=activation.enable(&mut r,pages[0],queue,table,1_000_000,absent,|regs|{
            let expected=regs.read32(0x1c);
            producer.submit(regs,&mut m,expected,1_000_000)==Ok(130)
        });
        if let Err(e)=result{
            line(match e{
                vtd_mapping::IrEnableError::Address=>b"BEE:IR:ADDRESS",
                vtd_mapping::IrEnableError::Profile=>b"BEE:IR:PROFILE",
                vtd_mapping::IrEnableError::State=>b"BEE:IR:STATE",
                vtd_mapping::IrEnableError::Memory=>b"BEE:IR:MEMORY",
                vtd_mapping::IrEnableError::Readback=>b"BEE:IR:READBACK",
                vtd_mapping::IrEnableError::Invalidate=>b"BEE:IR:INVALIDATE",
                vtd_mapping::IrEnableError::Timeout=>b"BEE:IR:TIMEOUT",
            });return false;
        }
        use vtd_root::Registers;
        if !activation.active() || !absent() || r.read32(0x1c)!=((3<<30)|(1<<26)|(1<<25)|(1<<24)) ||
            r.read64(0xb8)!=table|7 ||
            producer.submit(&mut r,&mut m,(3<<30)|(1<<26)|(1<<25)|(1<<24),1_000_000)!=Ok(131){return false;}
        line(b"BEE:IR:DENY_ALL_PASS");
        if !fixture_msi_stage(topology){line(b"BEE:MSI:STAGE_REJECT");return false;}
        if !absent() || r.read32(0x34)!=0{return false;}
        line(b"BEE:MSI:STAGE_PASS");
        let mut backend=GuestIrTable{table,context:pages[1],root:pages[0],queue,regs:&mut r,
            producer:&mut producer,memory:&mut m,topology,nonce:131};
        let Ok(route)=vtd_mapping::Irte::new(0x20,0x50,0,0x20,0x50,&[0])else{return false;};
        let Some(mut slot)=vtd_mapping::IrPublication::new(1,256)else{return false;};
        if slot.publish(route,&mut backend).is_err(){line(b"BEE:IR:PUBLICATION_REJECT");return false;}
        // Revalidate the actual staged message after IEC completion, while
        // both endpoints remain disabled. Never arm on configuration drift.
        let staged=fixture_pci_scope(||{
            let owned=||topology.verify_disabled(fixture_pci_read).is_ok();
            let mut cfg=GuestIrPci{device:4};
            let Ok(cap)=pci::MsiCapability::discover(&mut cfg,0x11e81234)else{return false;};
            let Ok(msg)=pci::RemapMsi::new(1,256,1,0x20,0x20)else{return false;};
            cap.verify_staged(&mut cfg,0x11e81234,msg,owned).is_ok()
        }).unwrap_or(false);
        if !staged {
            // Attempt removal through the sole QI owner; never report success.
            let _=slot.revoke(&mut backend);
            line(b"BEE:MSI:POST_PUBLICATION_REJECT");
            return false;
        }
        line(b"BEE:IR:PUBLICATION_PASS");
        if slot.revoke(&mut backend).is_err(){line(b"BEE:IR:REVOCATION_REJECT");return false;}
        backend.nonce==133 && (0..512).all(|i|dual_read(table,i)==0)
    })==Some(true);
    ok && (0..512).all(|i|dual_read(pages[1],i)==0 && dual_read(table,i)==0) &&
        (1..512).all(|i|dual_read(status,i)==0) && dual_read(status,0)==133 &&
        fixture_pci_scope(||topology.verify_disabled(fixture_pci_read).is_ok()).unwrap_or(false) && protections_ok()
}
