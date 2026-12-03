#![cfg_attr(target_os = "none", no_std)]
//! Early x86-64 laboratory: logical capabilities and initial page protection, not domain isolation.

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod memory;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod runtime;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod domain;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod acpi;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod dmar;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod vtd;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod vtd_root;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod edu;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod pci;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod pci_topology;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod vtd_fault;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod vtd_mapping;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod smp_work;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod smp_frames;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod revocation;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod smp_scheduler;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
mod triphylax_model;

// Experimental model: host tests only, never linked into the physical kernel.
#[cfg(test)]
mod paradigm_lab;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u8);
impl Rights {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(4);
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits == 0 || bits & !7 != 0 || bits & 6 == 6 {
            None
        } else {
            Some(Self(bits))
        }
    }
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    slot: u16,
    generation: u32,
}
#[derive(Clone, Copy)]
struct Entry {
    generation: u32,
    rights: Option<Rights>,
    retired: bool,
}
pub struct Table<const N: usize> {
    entries: [Entry; N],
}
impl<const N: usize> Default for Table<N> {
    fn default() -> Self { Self::new() }
}
impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Self { entries: [Entry { generation: 1, rights: None, retired: false }; N] }
    }
    pub fn mint(&mut self, slot: usize, rights: Rights) -> Option<Handle> {
        let index = u16::try_from(slot).ok()?;
        let e = self.entries.get_mut(slot)?;
        if e.retired || e.rights.is_some() { return None; }
        e.rights = Some(rights);
        Some(Handle { slot: index, generation: e.generation })
    }
    pub fn check(&self, h: Handle, required: Rights) -> bool {
        self.entries.get(usize::from(h.slot)).is_some_and(|e|
            !e.retired && e.generation == h.generation &&
            e.rights.is_some_and(|r| r.contains(required)))
    }
    pub fn revoke(&mut self, h: Handle) -> bool {
        let Some(e) = self.entries.get_mut(usize::from(h.slot)) else { return false; };
        if e.retired || e.generation != h.generation || e.rights.is_none() { return false; }
        e.rights = None;
        match e.generation.checked_add(1) {
            Some(next) => e.generation = next,
            None => e.retired = true,
        }
        true
    }
}
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod boot {
    use super::*;
    use core::arch::asm;
    fn line(s: &[u8]) {
        for &b in s.iter().chain(b"\r\n".iter()) {
            for _ in 0..200_000 {
                let ready: u8;
                unsafe { asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nomem, nostack, preserves_flags)); }
                if ready & 0x20 != 0 {
                    unsafe { asm!("out dx, al", in("dx") 0x3f8u16, in("al") b, options(nomem, nostack, preserves_flags)); }
                    break;
                }
            }
        }
    }
    fn finish(success: bool) -> ! {
        // QEMU laboratory debug-exit device only. Never a production backend.
        let value: u32 = if success { 0x10 } else { 0x11 };
        unsafe { asm!("out dx, eax", in("dx") 0xf4u16, in("eax") value, options(nomem, nostack)); }
        loop { unsafe { asm!("cli; hlt", options(nomem, nostack)); } }
    }
    extern "C" {
        static pml4: u8;
        static pdpt: u8;
        static pd: u8;
        static pt: u8;
        static mut scratch_pt: [u64; 512];
        static boot_mmap_len: u32;
        static boot_mmap: [u8; memory::MAX_MAP];
        static __text_start: u8;
        static __text_end: u8;
        static __data_start: u8;
        static __bss_end: u8;
        fn bee_fault_probe();
        fn bee_timer_probe() -> u64;
        fn bee_user_probe() -> u64;
        fn bee_domain_probe(domains: *mut core::ffi::c_void) -> u64;
        static domain_a_root: u8;
        static domain_b_root: u8;
        static domain_a_data: u8;
        static domain_b_data: u8;
        fn bee_preempt_probe() -> u64;
        fn bee_smp_expected() -> u64;
        fn bee_vtd_fixture() -> u64;
        fn bee_smp_probe(ids: *const u8, count: usize) -> u64;
        static task_stack_a: u8;
        static task_stack_a_top: u8;
        static task_stack_b: u8;
        static task_stack_b_top: u8;
        fn bee_run_task(top: usize, entry: extern "C" fn(*mut core::ffi::c_void, *const core::ffi::c_void) -> u64,
                        rt: *mut core::ffi::c_void, args: *const core::ffi::c_void) -> u64;
    }

    // Read the actual bootstrap tables. Mask only CPU-maintained A/D bits.
    fn protections_ok() -> bool {
        let cr0: u64;
        let cr3: u64;
        let efer_low: u32;
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            asm!("rdmsr", in("ecx") 0xc0000080u32, out("eax") efer_low,
                 out("edx") _, options(nomem, nostack));
        }
        if cr0 & (1 << 16) == 0 || efer_low & (1 << 11) == 0 { return false; }
        let pml4_addr = core::ptr::addr_of!(pml4) as usize;
        let pdpt_addr = core::ptr::addr_of!(pdpt) as usize;
        let pd_addr = core::ptr::addr_of!(pd) as usize;
        let pt_addr = core::ptr::addr_of!(pt) as usize;
        if cr3 != pml4_addr as u64 { return false; }
        let text_start = core::ptr::addr_of!(__text_start) as usize;
        let text_end = core::ptr::addr_of!(__text_end) as usize;
        let data_start = core::ptr::addr_of!(__data_start) as usize;
        let bss_end = core::ptr::addr_of!(__bss_end) as usize;
        if !(0x100000 < text_start && text_start < text_end &&
             text_end <= data_start && data_start < bss_end && bss_end <= 0x200000) ||
            [text_start, text_end, data_start, bss_end].iter().any(|x| x & 4095 != 0) {
            return false;
        }
        let scratch_addr = core::ptr::addr_of!(scratch_pt) as usize;
        for (table, next) in [(pml4_addr,pdpt_addr),(pdpt_addr,pd_addr),(pd_addr,pt_addr)] {
            for i in 0..512 {
                // SAFETY: these are mapped, aligned bootstrap table pages.
                let actual = unsafe { core::ptr::read_volatile((table as *const u64).add(i)) };
                let expected = if i == 0 { next as u64 | 3 }
                    else if table == pd_addr && i == 1 { scratch_addr as u64 | 3 }
                    else { 0 };
                if actual & !0x60 != expected { return false; }
            }
        }
        for i in 0..512 {
            let addr = i * 4096;
            let expected = if !(0x100000..bss_end).contains(&addr) { 0 }
                else if (text_start..text_end).contains(&addr) { addr as u64 | 1 }
                else if addr >= data_start { addr as u64 | 3 | (1u64 << 63) }
                else { addr as u64 | 1 | (1u64 << 63) };
            let actual = unsafe { core::ptr::read_volatile((pt_addr as *const u64).add(i)) };
            if actual & !0x60 != expected { return false; }
        }
        for i in 0..512 {
            if unsafe { core::ptr::read_volatile((scratch_addr as *const u64).add(i)) } != 0 {
                return false;
            }
        }
        true
    }

    // Only one BSP, interrupts disabled, no DMA, no untrusted execution.
    // This private synchronous mapping is never returned to the caller.
    fn with_scratch<T>(addr: u64, op: impl FnOnce(*mut u64) -> T) -> Option<T> {
        use memory::*;
        if !(ARENA_START..ARENA_END).contains(&addr) || addr % PAGE != 0 { return None; }
        let pte = core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
        let va = ARENA_START as usize;
        unsafe {
            if core::ptr::read_volatile(pte) != 0 { return None; }
            core::ptr::write_volatile(pte, addr | 3 | (1u64 << 63));
            asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
            let result = op(va as *mut u64);
            core::ptr::write_volatile(pte, 0);
            asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
            Some(result)
        }
    }
    fn scrub(addr: u64) -> bool {
        with_scratch(addr, |p| {
            for i in 0..512 { unsafe { core::ptr::write_volatile(p.add(i), 0); } }
            (0..512).all(|i| unsafe { core::ptr::read_volatile(p.add(i)) == 0 })
        }) == Some(true)
    }
    fn memory_self_test(map: &memory::MemoryMap<'_>) -> bool {
        use memory::*;
        let mut pool = FramePool::new(map);
        let initial = pool.free_count();
        if initial < 2 { return false; }
        let Some(rw) = Rights::from_bits(3) else { return false; };
        let Some(a) = pool.allocate(1, rw, scrub) else { return false; };
        let Some(b) = pool.allocate(1, rw, scrub) else { return false; };
        let Some(pa) = pool.resolve(1,a,Rights::WRITE) else { return false; };
        let Some(pb) = pool.resolve(1,b,Rights::WRITE) else { return false; };
        if pa == pb || !map.usable(pa) || !map.usable(pb)
            || pool.resolve(2,a,Rights::READ).is_some()
            || pool.resolve(1,a,Rights::EXECUTE).is_some()
            || pool.allocate(1,Rights::EXECUTE,scrub).is_some()
            || pool.release(2,a,scrub) { return false; }
        if with_scratch(pa, |p| {
            unsafe {
                core::ptr::write_volatile(p, 0xbee0_bee0);
                core::ptr::write_volatile(p.add(511), 0xcafe_cafe);
                core::ptr::read_volatile(p) == 0xbee0_bee0 &&
                core::ptr::read_volatile(p.add(511)) == 0xcafe_cafe
            }
        }) != Some(true) { return false; }
        if with_scratch(pb, |p| (0..512).all(|i| unsafe {
            core::ptr::read_volatile(p.add(i)) == 0
        })) != Some(true) { return false; }
        if !pool.release(1,a,scrub) || pool.resolve(1,a,Rights::READ).is_some() ||
            pool.release(1,a,scrub) { return false; }
        // Verify zero after release, BEFORE allocation can scrub a second time.
        if with_scratch(pa, |p| (0..512).all(|i| unsafe {
            core::ptr::read_volatile(p.add(i)) == 0
        })) != Some(true) { return false; }
        let Some(c) = pool.allocate(2,Rights::READ,scrub) else { return false; };
        if c == a || pool.resolve(2,c,Rights::READ) != Some(pa)
            || pool.resolve(2,c,Rights::WRITE).is_some()
            || pool.resolve(1,a,Rights::READ).is_some() { return false; }
        pool.release(2,c,scrub) && pool.release(1,b,scrub)
            && pool.free_count() == initial && protections_ok()
    }
    struct DispatchArgs { peer: runtime::TaskId, phase: u8, low: usize, top: usize }
    fn on_stack(args: &DispatchArgs) -> bool {
        let sp: usize;
        unsafe { asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)); }
        (args.low..args.top).contains(&sp)
    }
    extern "C" fn receiver_step(rt: *mut core::ffi::c_void, arg: *const core::ffi::c_void) -> u64 {
        use runtime::*;
        // Only bee_run_task calls these with live, unique kernel-owned pointers.
        let (rt,a) = unsafe { (&mut *rt.cast::<Runtime>(), &*arg.cast::<DispatchArgs>()) };
        if !on_stack(a) { return 0; }
        let ok = match a.phase {
            0 => rt.receive() == Receive::Blocked,
            1 => rt.receive() == Receive::Message(Message{sender:a.peer,value:42}) && rt.yield_now(),
            2 => rt.receive() == Receive::Message(Message{sender:a.peer,value:84})
                 && rt.receive() == Receive::Denied && rt.exit(),
            _ => false,
        };
        u64::from(ok)
    }
    extern "C" fn sender_step(rt: *mut core::ffi::c_void, arg: *const core::ffi::c_void) -> u64 {
        use runtime::*;
        let (rt,a) = unsafe { (&mut *rt.cast::<Runtime>(), &*arg.cast::<DispatchArgs>()) };
        if !on_stack(a) { return 0; }
        let ok = match a.phase {
            0 => rt.send(a.peer,42) == Send::Sent && rt.yield_now(),
            1 => rt.send(a.peer,84) == Send::Sent && rt.exit(),
            _ => false,
        };
        u64::from(ok)
    }
    fn runtime_self_test() -> bool {
        use runtime::*;
        let mut rt = Runtime::new();
        let Some(receiver) = rt.spawn() else { return false; };
        let Some(sender) = rt.spawn() else { return false; };
        if !rt.bind(receiver,sender) { return false; }
        let low_a = core::ptr::addr_of!(task_stack_a) as usize;
        let top_a = core::ptr::addr_of!(task_stack_a_top) as usize;
        let low_b = core::ptr::addr_of!(task_stack_b) as usize;
        let top_b = core::ptr::addr_of!(task_stack_b_top) as usize;
        if top_a-low_a != 16384 || top_b-low_b != 16384 || top_a > low_b { return false; }
        let mut ra=0;
        let mut sb=0;
        for expected in [receiver,sender,receiver,sender,receiver] {
            if rt.dispatch() != Some(expected) { return false; }
            let (entry,args): (extern "C" fn(*mut core::ffi::c_void,*const core::ffi::c_void)->u64, _) =
                if expected == receiver {
                    let a=DispatchArgs{peer:sender,phase:ra,low:low_a,top:top_a};
                    ra+=1; (receiver_step,a)
                } else {
                    let a=DispatchArgs{peer:receiver,phase:sb,low:low_b,top:top_b};
                    sb+=1; (sender_step,a)
                };
            let result=unsafe { bee_run_task(args.top,entry,(&mut rt as *mut Runtime).cast(),
                                                (&args as *const DispatchArgs).cast()) };
            if result != 1 { return false; }
        }
        ra==3 && sb==2 && rt.dispatch().is_none() && protections_ok()
    }
    // Single BSP, IRQs masked, no APs launched and no untrusted DMA.
    // The local registry stays live across the supervisor entry calls.
    #[no_mangle]
    unsafe extern "C" fn bee_domain_activate(d: *mut core::ffi::c_void, root: u64) -> u64 {
        unsafe { d.cast::<domain::Domains>().as_mut() }.and_then(|d| d.activate(root)).unwrap_or(0)
    }
    #[no_mangle]
    unsafe extern "C" fn bee_domain_authorize(d: *const core::ffi::c_void, root: u64, cap:u64, ptr:u64,len:u64)->i64 {
        unsafe { d.cast::<domain::Domains>().as_ref() }.map_or(-2, |d|d.authorize_read(root,cap,ptr,len))
    }
    #[no_mangle]
    unsafe extern "C" fn bee_domain_deactivate(d: *mut core::ffi::c_void,root:u64)->u64 {
        u64::from(unsafe { d.cast::<domain::Domains>().as_mut() }.is_some_and(|d|d.deactivate(root)))
    }
    fn domain_self_test()->bool {
        use domain::{Domains,Layout};
        let mut d=Domains::new();
        let a=Layout{root:core::ptr::addr_of!(domain_a_root) as u64,data:core::ptr::addr_of!(domain_a_data) as u64};
        let b=Layout{root:core::ptr::addr_of!(domain_b_root) as u64,data:core::ptr::addr_of!(domain_b_data) as u64};
        let mut previous=[0;2];
        for _ in 0..2 {
            let Some(ha)=d.provision(a) else{return false;};
            let Some(hb)=d.provision(b) else{return false;};
            if ha==previous[0] || hb==previous[1] {return false;}
            if unsafe{bee_domain_probe((&mut d as *mut Domains).cast())}!=1 || !protections_ok() {return false;}
            // No PCID or global domain mapping: switching to base CR3
            // invalidates old translations on this sole active CPU.
            let cr4:u64;
            unsafe {asm!("mov {}, cr4",out(reg) cr4,options(nomem,nostack,preserves_flags));}
            if cr4&(1<<17)!=0 {return false;}
            let scrub=|layout:Layout| {
                for (addr,pages) in [(layout.root,5),(layout.data,2)] {
                    for i in 0..pages*512 {
                        unsafe {core::ptr::write_volatile((addr as *mut u64).add(i),0);}
                    }
                    if !(0..pages*512).all(|i|unsafe{core::ptr::read_volatile((addr as *const u64).add(i))==0}) {return false;}
                }
                true
            };
            if !d.release(ha,scrub) || !d.release(hb,scrub) {return false;}
            previous=[ha,hb];
        }
        protections_ok()
    }
    // QEMU pc/SeaBIOS 128 MiB profile. Read only conventional RAM, BIOS
    // window or bounded high RAM. Never map arbitrary firmware MMIO pointers.
    // One active BSP, IRQ masked, no device assignment. No mapping survives.
    fn firmware_read(mut addr:u64,mut out:&mut[u8])->bool {
        let Some(end)=addr.checked_add(out.len() as u64) else {return false;};
        if !((addr>=0x400 && end<=0xa0000) || (addr>=0xe0000 && end<=0x100000) ||
             (addr>=0x100000 && end<=128*1024*1024)) {return false;}
        let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
        let va=0x200000usize;
        while !out.is_empty() {
            let off=(addr&4095) as usize;
            let n=core::cmp::min(4096-off,out.len());
            unsafe {
                if core::ptr::read_volatile(pte)!=0 {return false;}
                core::ptr::write_volatile(pte,(addr&!4095)|1|(1u64<<63));
                asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
                for (i,v) in out[..n].iter_mut().enumerate() {
                    *v=core::ptr::read_volatile((va+off+i) as *const u8);
                }
                core::ptr::write_volatile(pte,0);
                asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            }
            addr+=n as u64;out=&mut out[n..];
        }
        true
    }
    // Fixed Q35 laboratory aperture, sole BSP, interrupts masked.
    // Read-only supervisor/NX mapping with PAT index 3 verified UC.
    // No IOMMU register write is performed.
    fn vtd_hex(label:&[u8],value:u64){
        let mut buf=[0u8;64];
        if label.len()+16>buf.len(){return;}
        buf[..label.len()].copy_from_slice(label);
        for i in 0..16 {
            buf[label.len()+i]=b"0123456789abcdef"[((value>>(60-4*i))&15) as usize];
        }
        line(&buf[..label.len()+16]);
    }
    fn vtd_registers(map:&memory::MemoryMap<'_>,base:u64)->Option<vtd::Registers>{
        if base!=vtd::LAB_BASE || !map.excludes_usable(base,4096) {line(b"BEE:VTD:MMIO_RANGE");return None;}
        let flags:u64;
        unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
        if flags&(1<<9)!=0 {line(b"BEE:VTD:IRQ_ENABLED");return None;}
        if unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0 {line(b"BEE:VTD:NO_PAT");return None;}
        let pat_low:u32;
        unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat_low,out("edx")_,options(nomem,nostack));}
        if pat_low>>24!=0 {vtd_hex(b"BEE:VTD:PAT=",u64::from(pat_low));return None;}
        let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
        let va=0x200000usize;
        unsafe {
            if core::ptr::read_volatile(pte)!=0{line(b"BEE:VTD:WINDOW_BUSY");return None;}
            core::ptr::write_volatile(pte,base|1|8|16|(1u64<<63));
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            let regs=vtd::Registers{
                version:core::ptr::read_volatile(va as *const u32),
                cap:core::ptr::read_volatile((va+8) as *const u64),
                ecap:core::ptr::read_volatile((va+16) as *const u64),
                status:core::ptr::read_volatile((va+28) as *const u32),
            };
            core::ptr::write_volatile(pte,0);
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            if core::ptr::read_volatile(pte)!=0{line(b"BEE:VTD:WINDOW_STALE");return None;}
            vtd_hex(b"BEE:VTD:VER=",u64::from(regs.version));
            vtd_hex(b"BEE:VTD:CAP=",regs.cap);
            vtd_hex(b"BEE:VTD:ECAP=",regs.ecap);
            vtd_hex(b"BEE:VTD:GSTS=",u64::from(regs.status));
            Some(regs)
        }
    }
    // G05A.6d.7: fixed Q35 guest only, before AP startup and with IRQs masked.
    // The Q35 MCH PCIEXBAR (offset 0x60) must independently agree with MCFG.
    // Never use a firmware-provided arbitrary MMIO address.
    fn ecam_lab_witness(map:&memory::MemoryMap<'_>, topology:&pci_topology::Topology)->bool {
        const BASE:u64=0xb000_0000;
        const END:u64=0xc000_0000;
        let flags:u64;
        unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
        if flags&(1<<9)!=0 || !protections_ok() || !map.excludes_usable(BASE,END-BASE) ||
            unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0 {return false;}
        let pat:u32;
        unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat,out("edx")_,options(nomem,nostack));}
        if pat>>24!=0{return false;}
        let saved:u32;
        unsafe{asm!("in eax, dx",in("dx")0xcf8u16,out("eax")saved,options(nostack,preserves_flags));}
        let read_cfg=|a:u32|->u32{
            let value:u32;
            unsafe{
                asm!("out dx, eax",in("dx")0xcf8u16,in("eax")a,options(nostack,preserves_flags));
                asm!("in eax, dx",in("dx")0xcfcu16,out("eax")value,options(nostack,preserves_flags));
            }
            value
        };
        let mch=read_cfg(0x80000000);
        let lo=read_cfg(0x80000060);let hi=read_cfg(0x80000064);
        unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
        if mch!=0x29c08086 || lo!=0xb0000001 || hi!=0{return false;}
        let Ok(ecam)=acpi::Ecam::discover(&mut firmware_read,|a,b|a==BASE && b==END)
            else{return false;};
        let read=|addr:u64|->Option<u32>{
            if !(BASE..END).contains(&addr) || addr&3!=0{return None;}
            let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
            let va=0x200000usize;
            unsafe{
                if core::ptr::read_volatile(pte)!=0{return None;}
                // Supervisor read-only, NX, PAT index 3 (UC).
                core::ptr::write_volatile(pte,(addr&!4095)|1|8|16|(1u64<<63));
                asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
                let value=core::ptr::read_volatile((va+(addr&4095) as usize) as *const u32);
                core::ptr::write_volatile(pte,0);
                asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
                if core::ptr::read_volatile(pte)!=0{return None;}
                Some(value)
            }
        };
        if ecam.address(0,0,0,0).and_then(read)!=Some(mch){return false;}
        for slot in [4,5] {
            let bdf=pci_topology::Bdf{bus:0,device:slot,function:0};
            let Some(i)=topology.find(bdf)else{return false;};
            let Some(n)=topology.nodes[i]else{return false;};
            let id=u32::from(n.info.vendor)|(u32::from(n.info.product)<<16);
            if id!=0x11e81234 ||
                ecam.address(0,slot,0,0).and_then(read)!=Some(id) ||
                ecam.address(0,slot,0,4).and_then(read).map(|v|v as u16)!=Some(n.info.command&!4) ||
                ecam.address(0,slot,0,0).and_then(read)!=Some(id){return false;}
        }
        // Recheck hardware aperture and host identity after MMIO reads.
        let same=read_cfg(0x80000000)==mch && read_cfg(0x80000060)==lo && read_cfg(0x80000064)==hi;
        unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
        same && protections_ok()
    }
    // Statically pinned kernel-owned pages, outside the 2–4 MiB frame arena.
    // Never reclaim, even after an uncertain command completion.
    static mut VTD_ROOT:vtd_root::Table=vtd_root::Table::zero();
    static mut VTD_CONTEXT:vtd_root::Table=vtd_root::Table::zero();
    struct VtdMmio(usize);
    impl vtd_root::Registers for VtdMmio {
        fn read32(&mut self,o:usize)->u32 {
            unsafe{core::ptr::read_volatile((self.0+o) as *const u32)}
        }
        fn read64(&mut self,o:usize)->u64 {
            unsafe{core::ptr::read_volatile((self.0+o) as *const u64)}
        }
        fn write32(&mut self,o:usize,v:u32) {
            unsafe{core::ptr::write_volatile((self.0+o) as *mut u32,v);}
        }
        fn write64(&mut self,o:usize,v:u64) {
            unsafe{core::ptr::write_volatile((self.0+o) as *mut u64,v);}
        }
    }
    // Called once after successful read-only inspection, before AP startup.
    // Fixed Q35 laboratory, no device assignment; TE is never set.
    fn vtd_install_root(map:&memory::MemoryMap<'_>)->bool {
        let root=core::ptr::addr_of_mut!(VTD_ROOT).cast::<u64>();
        let context=core::ptr::addr_of_mut!(VTD_CONTEXT).cast::<u64>();
        let rp=root as u64;let cp=context as u64;
        let Ok(pointer)=vtd_root::context_pointer(rp,cp)else{return false;};
        let data=core::ptr::addr_of!(__data_start) as u64;
        let end=core::ptr::addr_of!(__bss_end) as u64;
        if [rp,cp].iter().any(|&p|p<data || p+4096>end || !map.usable(p))
            || !map.excludes_usable(vtd::LAB_BASE,4096){return false;}
        let flags:u64;
        unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
        if flags&(1<<9)!=0 || unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0{return false;}
        let pat:u32;
        unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat,out("edx")_,options(nomem,nostack));}
        if pat>>24!=0{return false;}
        let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
        let va=0x200000usize;
        unsafe {
            if core::ptr::read_volatile(pte)!=0{return false;}
            for i in 0..512{
                core::ptr::write_volatile(context.add(i),0);
                core::ptr::write_volatile(root.add(i),vtd_root::expected_word(i,pointer));
            }
            if !(0..512).all(|i|core::ptr::read_volatile(context.add(i))==0 &&
                core::ptr::read_volatile(root.add(i))==vtd_root::expected_word(i,pointer)){
                return false;
            }
            // Conservative whole-cache flush for the sole CPU laboratory.
            // ECAP.C may be clear; do not rely on coherent table walks.
            asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));
            core::ptr::write_volatile(pte,vtd::LAB_BASE|3|8|16|(1u64<<63));
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            let result=vtd_root::install(&mut VtdMmio(va),rp,1_000_000);
            core::ptr::write_volatile(pte,0);
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            if core::ptr::read_volatile(pte)!=0{return false;}
            if let Err(e)=result {
                line(match e{
                    vtd_root::Error::Address=>b"BEE:VTD:ROOT_ADDRESS",
                    vtd_root::Error::State=>b"BEE:VTD:ROOT_STATE",
                    vtd_root::Error::Readback=>b"BEE:VTD:ROOT_READBACK",
                    vtd_root::Error::Timeout=>b"BEE:VTD:ROOT_TIMEOUT",
                });
                return false;
            }
            if !(0..512).all(|i|core::ptr::read_volatile(context.add(i))==0 &&
                core::ptr::read_volatile(root.add(i))==vtd_root::expected_word(i,pointer)){
                return false;
            }
        }
        vtd_hex(b"BEE:VTD:ROOT_PA=",rp);
        protections_ok()
    }
    // Fixed Q35 laboratory, before AP startup. The firmware coverage gate
    // is mandatory for TE; a rejected profile may only invalidate with TE off.
    fn vtd_apply_root(map:&memory::MemoryMap<'_>,activation_authorized:bool)->bool {
        let root=core::ptr::addr_of_mut!(VTD_ROOT).cast::<u64>();
        let context=core::ptr::addr_of_mut!(VTD_CONTEXT).cast::<u64>();
        let rp=root as u64;let cp=context as u64;
        let Ok(pointer)=vtd_root::context_pointer(rp,cp)else{return false;};
        let data=core::ptr::addr_of!(__data_start) as u64;
        let end=core::ptr::addr_of!(__bss_end) as u64;
        if [rp,cp].iter().any(|&p|p<data || p+4096>end || !map.usable(p))
            || !map.excludes_usable(vtd::LAB_BASE,4096) || !protections_ok(){return false;}
        let flags:u64;
        unsafe{asm!("pushfq; pop {}",out(reg)flags,options(preserves_flags));}
        if flags&(1<<9)!=0 || unsafe{core::arch::x86_64::__cpuid(1)}.edx&(1<<16)==0{return false;}
        let pat:u32;
        unsafe{asm!("rdmsr",in("ecx")0x277u32,out("eax")pat,out("edx")_,options(nomem,nostack));}
        if pat>>24!=0{return false;}
        let verify=||unsafe{(0..512).all(|i|core::ptr::read_volatile(context.add(i))==0 &&
            core::ptr::read_volatile(root.add(i))==vtd_root::expected_word(i,pointer))};
        let pte=core::ptr::addr_of_mut!(scratch_pt).cast::<u64>();
        let va=0x200000usize;
        let result=unsafe{
            if core::ptr::read_volatile(pte)!=0 || !verify(){return false;}
            asm!("mfence; wbinvd; mfence",options(nostack,preserves_flags));
            core::ptr::write_volatile(pte,vtd::LAB_BASE|3|8|16|(1u64<<63));
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            let result=if activation_authorized{
                vtd_root::activate_deny_all(&mut VtdMmio(va),rp,1_000_000,true,||verify())
            }else{
                vtd_root::invalidate_global(&mut VtdMmio(va),rp,1_000_000)
                    .map_err(vtd_root::ActivationError::Invalidate)
            };
            core::ptr::write_volatile(pte,0);
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            if core::ptr::read_volatile(pte)!=0 || !verify(){return false;}
            result
        };
        match result {
            Ok(w)=>{
                vtd_hex(b"BEE:VTD:DRAIN_REQUESTS=",u64::from(w.read_drain_requested)|
                    (u64::from(w.write_drain_requested)<<1));
                protections_ok()
            },
            Err(e)=>{
                line(match e{
                    vtd_root::ActivationError::Invalidate(vtd_root::InvalidateError::Profile)=>b"BEE:VTD:INVALIDATE_PROFILE",
                    vtd_root::ActivationError::Invalidate(vtd_root::InvalidateError::State)=>b"BEE:VTD:INVALIDATE_STATE",
                    vtd_root::ActivationError::Invalidate(vtd_root::InvalidateError::Busy)=>b"BEE:VTD:INVALIDATE_BUSY",
                    vtd_root::ActivationError::Invalidate(vtd_root::InvalidateError::Timeout)=>b"BEE:VTD:INVALIDATE_TIMEOUT",
                    vtd_root::ActivationError::Invalidate(vtd_root::InvalidateError::Granularity)=>b"BEE:VTD:INVALIDATE_GRANULARITY",
                    vtd_root::ActivationError::Coverage=>b"BEE:VTD:TE_COVERAGE",
                    vtd_root::ActivationError::Tables=>b"BEE:VTD:TE_TABLES",
                    vtd_root::ActivationError::State=>b"BEE:VTD:TE_STATE",
                    vtd_root::ActivationError::Timeout=>b"BEE:VTD:TE_TIMEOUT",
                });
                false
            }
        }
    }
    include!("guest_edu.rs");
    static REVOKE:revocation::Revocation=revocation::Revocation::new();
    #[no_mangle]
    extern "C" fn bee_revoke_begin(mask:u64)->u64 {
        u64::from(mask<=u64::from(u8::MAX) && REVOKE.begin(1,mask as u8))
    }
    #[no_mangle]
    extern "C" fn bee_revoke_ack(slot:u64)->u64 {
        u64::from(slot<=3 && REVOKE.ack(1,slot as u8))
    }
    #[no_mangle]
    extern "C" fn bee_revoke_finish(timeout:u64,old:*mut u64)->u64 {
        use revocation::Finish;
        if timeout>1 || old.is_null() || (old as usize)&4095!=0{return 0;}
        let unchanged=||unsafe{core::ptr::read_volatile(old)==0x1234 &&
            (1..512).all(|i|core::ptr::read_volatile(old.add(i))==0)};
        if !unchanged(){return 0;}
        match REVOKE.finish(1,timeout==1,||{
            for i in 0..512{unsafe{core::ptr::write_volatile(old.add(i),0);}}
            (0..512).all(|i|unsafe{core::ptr::read_volatile(old.add(i))==0})
        }){
            Finish::Recycled if timeout==0=>{
                unsafe{core::ptr::write_volatile(old,0x9abc);}
                u64::from(unsafe{core::ptr::read_volatile(old)==0x9abc})
            },
            Finish::Quarantined if timeout==1 && unchanged() && REVOKE.is_quarantined(1)
                && !REVOKE.ack(1,3)=>2,
            _=>0
        }
    }
    static SMP_WORK:smp_work::Work=smp_work::Work::new();
    static SMP_SCHED:smp_scheduler::Scheduler=smp_scheduler::Scheduler::new();
    static SMP_COUNT:core::sync::atomic::AtomicUsize=core::sync::atomic::AtomicUsize::new(0);
    static SMP_FRAMES:smp_frames::Frames=smp_frames::Frames::new();
    // Only the trusted worker owns this slot's PTE; no other CPU installs
    // the same virtual leaf. No IRQ, PCID, persistent mapping or DMA here.
    fn smp_window(slot:usize,pte:*mut u64,addr:u64,op:impl FnOnce(*mut u64)->bool)->bool{
        if slot>=4 || pte.is_null() || !(memory::ARENA_START..memory::ARENA_END).contains(&addr)
            || addr%memory::PAGE!=0 {return false;}
        let va=0x210000+slot*4096;
        unsafe{
            if core::ptr::read_volatile(pte)!=0{return false;}
            core::ptr::write_volatile(pte,addr|3|(1u64<<63));
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            let ok=op(va as *mut u64);
            core::ptr::write_volatile(pte,0);
            asm!("invlpg [{}]",in(reg)va,options(nostack,preserves_flags));
            ok && core::ptr::read_volatile(pte)==0
        }
    }
    #[no_mangle]
    extern "C" fn bee_smp_worker(slot:usize,pte:*mut u64)->u64 {
        let n=SMP_COUNT.load(core::sync::atomic::Ordering::Acquire);
        if slot>=4 || !SMP_WORK.worker(slot) || !SMP_SCHED.worker(slot,n){return 0;}
        let owner=slot as u8+1;
        let scrub=|addr|smp_window(slot,pte,addr,|p|{
            for i in 0..512{unsafe{core::ptr::write_volatile(p.add(i),0);}}
            (0..512).all(|i|unsafe{core::ptr::read_volatile(p.add(i))==0})
        });
        for round in 1..=64u64{
            let Some(a)=SMP_FRAMES.allocate(owner,scrub) else{return 0;};
            let Some(b)=SMP_FRAMES.allocate(owner,scrub) else{return 0;};
            let token=(u64::from(owner)<<32)|round;
            if a==b || SMP_FRAMES.access(owner%4+1,a,|_|false) {return 0;}
            for (h,t) in [(a,token),(b,!token)]{
                if !SMP_FRAMES.access(owner,h,|addr|smp_window(slot,pte,addr,|p|{
                    if !(0..512).all(|i|unsafe{core::ptr::read_volatile(p.add(i))==0}){return false;}
                    for i in 0..512{unsafe{core::ptr::write_volatile(p.add(i),t^(i as u64));}}
                    true
                })){return 0;}
            }
            for (h,t) in [(a,token),(b,!token)]{
                if !SMP_FRAMES.access(owner,h,|addr|smp_window(slot,pte,addr,|p|
                    (0..512).all(|i|unsafe{core::ptr::read_volatile(p.add(i))==t^(i as u64)})))
                    || !SMP_FRAMES.release(owner,h,scrub) || SMP_FRAMES.access(owner,h,|_|false){return 0;}
            }
        }
        1
    }
    #[no_mangle]
    pub extern "C" fn rust_entry() -> ! {
        line(b"BEE:RUST64");
        let mut t = Table::<4>::new();
        let Some(h) = t.mint(0, Rights::READ) else { finish(false); };
        if !t.check(h, Rights::READ) || t.check(h, Rights::WRITE) ||
            !t.revoke(h) || t.check(h, Rights::READ) ||
            Rights::from_bits(6).is_some() {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:CAPS:PASS");
        if !triphylax_model::witness() { line(b"BEE:FAIL"); finish(false); }
        line(b"BEE:TRIPHYLAX:MODEL:PASS");
        if !protections_ok() { line(b"BEE:FAIL"); finish(false); }
        line(b"BEE:WX:PASS");
        let len = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(boot_mmap_len)) } as usize;
        if len == 0 || len > memory::MAX_MAP {
            line(b"BEE:MMAP:REJECT"); finish(false);
        }
        let raw = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(boot_mmap).cast::<u8>(),len) };
        let Ok(map) = memory::MemoryMap::parse(raw) else {
            line(b"BEE:MMAP:REJECT"); finish(false);
        };
        line(b"BEE:MMAP:PASS");
        // A distinct test-only link image, never an ordinary boot option.
        let fixture=unsafe{bee_vtd_fixture()};
        if fixture>2{line(b"BEE:VTD:FIXTURE:REJECT");finish(false);}
        if fixture==1{line(b"BEE:VTD:FIXTURE:FLAG");}
        if fixture==2{line(b"BEE:VTD:DUAL:FLAG");}
        match acpi::find_table(&mut firmware_read,b"DMAR") {
            Ok(None) => {
                if fixture!=0{line(b"BEE:VTD:FIXTURE:REJECT");finish(false);}
                line(b"BEE:DMAR:ABSENT");
            },
            Ok(Some((addr,n))) => match dmar::parse(&mut firmware_read,addr,n) {
                Ok(inv) => {
                    line(b"BEE:DMAR:INVENTORY:PASS");
                    if let Err(err)=vtd::inspect(&inv,|base|vtd_registers(&map,base)) {
                        line(match err {
                            vtd::Error::Profile=>b"BEE:VTD:PROFILE",
                            vtd::Error::Invalid=>b"BEE:VTD:INVALID",
                            vtd::Error::Unsupported=>b"BEE:VTD:UNSUPPORTED",
                            vtd::Error::Active=>b"BEE:VTD:ACTIVE",
                        });
                        if err==vtd::Error::Profile {
                            for u in inv.units.iter().flatten(){
                                vtd_hex(b"BEE:VTD:UNIT_BASE=",u.base);
                                vtd_hex(b"BEE:VTD:UNIT_SEGMENT=",u64::from(u.segment));
                                vtd_hex(b"BEE:VTD:UNIT_ALL=",u64::from(u.include_all));
                            }
                            vtd_hex(b"BEE:VTD:RMRR_COUNT=",inv.reserved.iter().flatten().count() as u64);
                        }
                        line(b"BEE:VTD:REJECT");finish(false);
                    }
                    if !protections_ok(){line(b"BEE:VTD:PROTECTION");line(b"BEE:VTD:REJECT");finish(false);}
                    line(b"BEE:VTD:CAPS:PASS");
                    if !vtd_install_root(&map){line(b"BEE:VTD:ROOT:REJECT");finish(false);}
                    line(b"BEE:VTD:ROOT:PASS");
                    // BSP only, before AP startup; configuration address latch
                    // is restored after the read-only inventory.
                    let saved:u32;
                    unsafe{asm!("in eax, dx",in("dx")0xcf8u16,out("eax")saved,options(nostack,preserves_flags));}
                    let endpoints=dmar::direct_endpoints(&mut firmware_read,addr,n);
                    let result=pci_topology::Topology::scan(|address|{
                        let value:u32;
                        unsafe{
                            asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
                            asm!("in eax, dx",in("dx")0xcfcu16,out("eax")value,options(nostack,preserves_flags));
                        }
                        value
                    });
                    unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
                    let topology=match result{
                        Ok(t) if t.count>0=>t,
                        _=>{line(b"BEE:PCI:REJECT");finish(false);}
                    };
                    let mut observed=[false;256];let mut downstream=0u64;
                    for node in topology.nodes.iter().flatten(){
                        let f=node.info;
                        if node.bdf.bus==0{observed[usize::from(f.device)*8+usize::from(f.function)]=true;}
                        else{downstream+=1;}
                        vtd_hex(b"BEE:PCI:BDF_ID=",(u64::from(node.bdf.bus)<<48)|(u64::from(f.device)<<40)|(u64::from(f.function)<<32)|(u64::from(f.vendor)<<16)|u64::from(f.product));
                        vtd_hex(b"BEE:PCI:CLASS_CMD=",(u64::from(f.class)<<24)|(u64::from(f.header)<<16)|u64::from(f.command));
                    }
                    vtd_hex(b"BEE:PCI:COUNT=",topology.count as u64);
                    vtd_hex(b"BEE:PCI:BUSES=",topology.buses as u64);
                    vtd_hex(b"BEE:PCI:DOWNSTREAM=",downstream);
                    line(b"BEE:PCI:INVENTORY:PASS");
                    line(b"BEE:PCI:TOPOLOGY:PASS");
                    match endpoints {
                        Ok(scopes)=>{
                            let mut matched=0u64;let mut absent=0u64;
                            for i in 0..256 {
                                if scopes[i] {if observed[i]{matched+=1;}else{absent+=1;}}
                            }
                            vtd_hex(b"BEE:DMAR:DIRECT_MATCH=",matched);
                            vtd_hex(b"BEE:DMAR:DIRECT_ABSENT=",absent);
                        },
                        Err(_)=>line(b"BEE:DMAR:DIRECT_UNSUPPORTED"),
                    }
                    let declared_coverage=match dmar::audit_topology(&mut firmware_read,addr,n,&topology){
                        Ok(a)=>{
                            vtd_hex(b"BEE:DMAR:PATH_MATCH=",a.matched as u64);
                            vtd_hex(b"BEE:DMAR:PATH_MISSING=",a.missing as u64);
                            vtd_hex(b"BEE:DMAR:SUBTREES=",a.subtrees as u64);
                            vtd_hex(b"BEE:DMAR:INTERRUPT_SCOPES=",a.interrupt as u64);
                            vtd_hex(b"BEE:DMAR:UNLISTED=",a.observed_unlisted as u64);
                            line(b"BEE:DMAR:PATH_AUDIT:PASS");
                            if fixture==1{
                                if dmar::audit_q35_edu_fixture(&a,&topology).is_err(){
                                    line(b"BEE:VTD:FIXTURE:REJECT");finish(false);
                                }
                                line(b"BEE:VTD:FIXTURE:IDENTITY_PASS");
                            }
                            if fixture==2{
                                if dmar::audit_q35_dual_edu_fixture(&a,&topology).is_err(){
                                    line(b"BEE:VTD:DUAL:REJECT");finish(false);
                                }
                                line(b"BEE:VTD:DUAL:IDENTITY_PASS");
                            }
                            dmar::declared_requester_gate(&a,topology.count).is_ok()
                        },
                        Err(_)=>{
                            line(b"BEE:DMAR:PATH_AUDIT:UNSUPPORTED");
                            if fixture!=0{line(b"BEE:VTD:FIXTURE:REJECT");finish(false);}
                            false
                        },
                    };
                    // BSP-only lab profile; no device assignment or translation.
                    // Disable observed functions using command-width I/O, preserving Status.
                    let mut disabled=0u64;
                    let mut valid=true;
                    for node in topology.nodes.iter().flatten().rev(){
                        let result=pci_topology::disable_bus_master(*node,|address|{
                            let value:u32;
                            unsafe{
                                asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
                                asm!("in eax, dx",in("dx")0xcfcu16,out("eax")value,options(nostack,preserves_flags));
                            }
                            value
                        },|address,command|{
                            unsafe{
                                asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
                                asm!("out dx, ax",in("dx")0xcfcu16,in("ax")command,options(nostack,preserves_flags));
                            }
                        });
                        match result{Ok(changed)=>disabled+=u64::from(changed),Err(_)=>valid=false}
                    }
                    unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
                    if !valid{line(b"BEE:PCI:BME:REJECT");finish(false);}
                    vtd_hex(b"BEE:PCI:BME_CLEARED=",disabled);
                    line(b"BEE:PCI:BME:PASS");
                    // A second independent enumeration catches changes after
                    // individual readbacks; it still cannot establish DMA drain.
                    let recheck=topology.verify_disabled(|address|{
                        let value:u32;
                        unsafe{
                            asm!("out dx, eax",in("dx")0xcf8u16,in("eax")address,options(nostack,preserves_flags));
                            asm!("in eax, dx",in("dx")0xcfcu16,out("eax")value,options(nostack,preserves_flags));
                        }
                        value
                    });
                    unsafe{asm!("out dx, eax",in("dx")0xcf8u16,in("eax")saved,options(nostack,preserves_flags));}
                    if recheck.is_err(){line(b"BEE:PCI:BME_RECHECK:REJECT");finish(false);}
                    line(b"BEE:PCI:BME_RECHECK:PASS");
                    if fixture==2{
                        if !ecam_lab_witness(&map,&topology){
                            line(b"BEE:ECAM:REJECT");finish(false);
                        }
                        line(b"BEE:ECAM:IDENTITY_PASS");
                        // Fixed positive controls before translation. Never enter ordinary boot.
                        if declared_coverage || !fixture_dual_controls(&map,&topology){
                            line(b"BEE:VTD:DUAL:REJECT");finish(false);
                        }
                        line(b"BEE:VTD:DUAL:CONTROL_PASS");
                        if !vtd_apply_root(&map,true){
                            line(b"BEE:VTD:DUAL:REJECT");finish(false);
                        }
                        line(b"BEE:VTD:INVALIDATE:PASS");
                        line(b"BEE:VTD:DUAL:TE_PASS");
                        if !fixture_dual_denials(&map,&topology){
                            line(b"BEE:VTD:DUAL:REJECT");finish(false);
                        }
                        line(b"BEE:VTD:DUAL:DENY_ALL_PASS");
                        if !fixture_dual_selective(&map,&topology){line(b"BEE:VTD:DUAL:REJECT");finish(false);}
                        line(b"BEE:VTD:DUAL:UNPUBLISHED_PASS");
                        if !fixture_qi_activation(&map,&topology){line(b"BEE:QI:REJECT");finish(false);}
                        line(b"BEE:QI:ENABLE_PASS");
                        if !fixture_qi_completion(&map,&topology){line(b"BEE:QI:COMPLETION_REJECT");finish(false);}
                        line(b"BEE:IR:DENY_ALL_PASS");
                        line(b"BEE:VTD:DUAL:COMPLETE");finish(true);
                    }
                    if fixture==1{
                        // Exact identity was checked above; the ordinary
                        // firmware gate is NOT satisfied by this lab image.
                        if declared_coverage{line(b"BEE:VTD:FIXTURE:REJECT");finish(false);}
                        let Some(control)=fixture_edu_control(&map,&topology)else{
                            line(b"BEE:EDU:CONTROL:REJECT");finish(false);
                        };
                        line(b"BEE:EDU:CONTROL:PASS");
                        if !vtd_apply_root(&map,true){
                            line(b"BEE:VTD:FIXTURE:REJECT");finish(false);
                        }
                        line(b"BEE:VTD:INVALIDATE:PASS");
                        line(b"BEE:VTD:FIXTURE:TE_PASS");
                        if !fixture_edu_denials(&map,&topology,&control){
                            line(b"BEE:EDU:DENIAL:REJECT");finish(false);
                        }
                        line(b"BEE:EDU:DENIAL:PASS");
                        if !fixture_edu_selective(&map,&topology,&control){
                            line(b"BEE:EDU:SELECTIVE:REJECT");finish(false);
                        }
                        line(b"BEE:EDU:SELECTIVE:PASS");
                        // This experiment never enters ordinary boot, never
                        // assigns a device and never claims physical coverage.
                        line(b"BEE:VTD:FIXTURE:COMPLETE");finish(true);
                    }
                    if !vtd_apply_root(&map,declared_coverage){
                        line(if declared_coverage{b"BEE:VTD:TE:REJECT"}else{b"BEE:VTD:INVALIDATE:REJECT"});
                        finish(false);
                    }
                    line(b"BEE:VTD:INVALIDATE:PASS");
                    if !declared_coverage{line(b"BEE:DMAR:DECLARED_COVERAGE:REJECT");finish(false);}
                    line(b"BEE:DMAR:DECLARED_COVERAGE:PASS");
                    line(b"BEE:VTD:TE:PASS");
                    line(b"BEE:DMAR:COVERAGE:UNPROVEN");
                },
                Err(_) => { line(b"BEE:DMAR:REJECT"); finish(false); }
            },
            Err(_) => { line(b"BEE:DMAR:REJECT"); finish(false); }
        }
        line(b"BEE:DMA:ASSIGNMENT:DISABLED");
        if !memory_self_test(&map) { line(b"BEE:FAIL"); finish(false); }
        line(b"BEE:FRAMES:PASS");
        // Finish the G03 scratch operations before enabling IRQs. The timer
        // probe disables interrupts again before any task dispatch.
        let ticks=unsafe { bee_timer_probe() };
        let flags: u64;
        unsafe { asm!("pushfq; pop {}", out(reg) flags, options(preserves_flags)); }
        if ticks < 3 || flags & (1<<9) != 0 {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:IRQ:PASS");
        if !runtime_self_test() { line(b"BEE:FAIL"); finish(false); }
        line(b"BEE:IPC:SCHED:PASS");
        if unsafe { bee_user_probe() } != 1 || !protections_ok() {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:RING3:PASS");
        if !domain_self_test() {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:DOMAINS:PASS");
        line(b"BEE:LIFECYCLE:PASS");
        if unsafe { bee_preempt_probe() } != 1 || !protections_ok() {
            line(b"BEE:FAIL"); finish(false);
        }
        line(b"BEE:PREEMPT:PASS");
        line(b"BEE:FXCAP:PASS");
        let expected=unsafe{bee_smp_expected()};
        if expected!=0 {
            let bsp=(unsafe { core::arch::x86_64::__cpuid(1) }.ebx>>24) as u8;
            let Ok(t)=acpi::discover(&mut firmware_read,bsp) else {line(b"BEE:ACPI:REJECT");finish(false);};
            if t.count as u64!=expected || !protections_ok(){line(b"BEE:ACPI:REJECT");finish(false);}
            line(b"BEE:ACPI:MADT:PASS");
            if !SMP_WORK.prepare(t.count) || !SMP_FRAMES.prepare(&map) || !SMP_SCHED.prepare_witness(t.count) {line(b"BEE:FAIL");finish(false);}
            SMP_COUNT.store(t.count,core::sync::atomic::Ordering::Release);
            let result=unsafe{bee_smp_probe(t.ids.as_ptr(),t.count)};
            if !(1..=2).contains(&result) || !protections_ok() || !SMP_WORK.verify() || !SMP_FRAMES.verify_free() || !SMP_SCHED.verify_witness() {line(b"BEE:FAIL");finish(false);}
            line(b"BEE:SMP:CPU_LOCAL:PASS");
            line(b"BEE:SMP:WORK_IPC:PASS");
            line(b"BEE:SMP:SCHED:PASS");
            line(b"BEE:SMP:FRAMES:PASS");
            if result==2 {line(b"BEE:SMP:REVOKE_TIMEOUT:PASS");finish(false);}
            line(b"BEE:SMP:SHOOTDOWN:PASS");
            line(b"BEE:SMP:REVOKE_REUSE:PASS");
        }
        unsafe { bee_fault_probe(); }
        line(b"BEE:BOOT:PASS");
        finish(true)
    }
    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        line(b"BEE:PANIC");
        finish(false)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rights_reject_wx_and_unknown() {
        for bits in [0, 6, 7, 8, 255] { assert!(Rights::from_bits(bits).is_none()); }
        assert!(Rights::from_bits(5).is_some());
    }
    #[test]
    fn revoke_invalidates_stale_handle() {
        let mut t = Table::<1>::new();
        let h = t.mint(0, Rights::READ).unwrap();
        assert!(t.check(h, Rights::READ));
        assert!(!t.check(h, Rights::WRITE));
        assert!(t.mint(0, Rights::WRITE).is_none());
        assert!(t.revoke(h));
        let next = t.mint(0, Rights::WRITE).unwrap();
        assert_ne!(h, next);
        assert!(!t.check(h, Rights::READ));
        assert!(!t.revoke(h));
        assert!(t.check(next, Rights::WRITE));
    }
    #[test]
    fn exhausted_generation_is_permanently_retired() {
        let mut t = Table::<1>::new();
        t.entries[0].generation = u32::MAX;
        let h = t.mint(0, Rights::READ).unwrap();
        assert!(t.revoke(h));
        assert!(t.mint(0, Rights::READ).is_none());
        assert!(!t.check(h, Rights::READ));
    }
    #[test]
    fn invalid_slot_is_rejected() {
        let mut t = Table::<1>::new();
        assert!(t.mint(1, Rights::READ).is_none());
        assert!(t.mint(65536, Rights::READ).is_none());
    }
}
