//! Test-only QEMU EDU protocol; never a general-purpose DMA driver.
//! Reference: QEMU EDU specification (PCI 1234:11e8).
const ID:usize=0;
const SRC:usize=0x80;
const DST:usize=0x88;
const COUNT:usize=0x90;
const CMD:usize=0x98;
const RUN:u64=1;
const TO_RAM:u64=2;
const BUFFER:u64=0x40000;
pub(crate) const CANARY_BYTES:u64=64;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Address,Identity,Busy,Readback,Timeout}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Direction{LoadSource,StoreDestination}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct CanaryPair{source:u64,destination:u64}
impl CanaryPair{
    /// Caller must independently prove both pages are pinned dedicated
    /// laboratory buffers, never kernel code, page tables or user memory.
    pub(crate) fn new(source:u64,destination:u64)->Result<Self,Error>{
        if source==destination || [source,destination].iter().any(|&p|
            !(0x100000..0x200000).contains(&p) || p&4095!=0){
            return Err(Error::Address);
        }
        Ok(Self{source,destination})
    }
}
pub(crate) trait Registers{
    fn read32(&mut self,offset:usize)->u32;
    fn read64(&mut self,offset:usize)->u64;
    fn write64(&mut self,offset:usize,value:u64);
}
/// Only two fixed 64-byte transfers between dedicated pages and EDU SRAM.
/// A completion proves the command ran, not that IOMMU granted the request.
/// Caller must check canary contents and independent remapper fault evidence.
pub(crate) fn transfer(r:&mut impl Registers,pair:CanaryPair,direction:Direction,budget:u32)
    ->Result<(),Error>{
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(pair.source,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,pair.destination,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Only the single IOVA from the fixed selective translation plan.
pub(crate) fn transfer_selective(r:&mut impl Registers,direction:Direction,budget:u32)
    ->Result<(),Error>{
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(crate::vtd_mapping::IOVA,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,crate::vtd_mapping::IOVA,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Fixed-plan negative probe only. Caller verifies exact fixture identity,
/// pinned page ownership, active translation and independent fault evidence.
pub(crate) fn transfer_probe(r:&mut impl Registers,plan:crate::vtd_mapping::Plan,
    probe:crate::vtd_mapping::Probe,direction:Direction,budget:u32)->Result<(),Error>{
    let address=plan.probe_iova(probe).ok_or(Error::Address)?;
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(address,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,address,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
/// Fixed dual-laboratory peer probe; only the other pinned data frame's
/// numerical address is permitted as the negative-test IOVA.
pub(crate) fn transfer_dual_peer(r:&mut impl Registers,plan:&crate::vtd_mapping::DualPlan,
    requester:usize,direction:Direction,budget:u32)->Result<(),Error>{
    let address=plan.peer_iova(requester).ok_or(Error::Address)?;
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(address,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,address,TO_RAM),
    };
    transfer_fixed(r,src,dst,dir,budget)
}
fn transfer_fixed(r:&mut impl Registers,src:u64,dst:u64,dir:u64,budget:u32)
    ->Result<(),Error>{
    if budget==0{return Err(Error::Timeout);}
    // A failed launch witness may follow a real command write. The caller
    // must retain the fixture quarantine on every error; no retry is implied.
    start_fixed(r,src,dst,dir)?.finish(r,budget)
}
/// Non-copyable witness of a command observed RUNning. The fixed fixture
/// must bind it to the same independently validated BAR throughout.
pub(crate) struct Pending{src:u64,dst:u64,dir:u64}
impl Pending{
    fn same(&self,r:&mut impl Registers)->bool{
        r.read32(ID)==0x010000ed && r.read64(SRC)==self.src &&
            r.read64(DST)==self.dst && r.read64(COUNT)==CANARY_BYTES &&
            r.read32(ID)==0x010000ed
    }
    pub(crate) fn running(&self,r:&mut impl Registers)->bool{
        // Check RUN before descriptor access as well as after it. A stopped
        // command is not an active witness, even if its descriptors match.
        r.read64(CMD)==RUN|self.dir && self.same(r) && r.read64(CMD)==RUN|self.dir
    }
    pub(crate) fn finish(self,r:&mut impl Registers,budget:u32)->Result<(),Error>{
        for _ in 0..budget{
            let status=r.read64(CMD);
            if status==self.dir{
                // A matching descriptor is not enough if RUN reappears during readback.
                return if self.same(r) && r.read64(CMD)==self.dir{Ok(())}else{Err(Error::Readback)};
            }
            if status!=RUN|self.dir{return Err(Error::Readback);}
            // Reject descriptor or identity drift while waiting, not only at completion.
            if !self.same(r){return Err(Error::Readback);}
            // Completion during readback is permitted, but command drift is not.
            let observed=r.read64(CMD);
            if observed==self.dir {
                // A completion observed on the last poll still needs a stable witness.
                return if self.same(r) && r.read64(CMD)==self.dir{Ok(())}else{Err(Error::Readback)};
            }
            if observed!=(RUN|self.dir){return Err(Error::Readback);}
            core::hint::spin_loop();
        }
        Err(Error::Timeout)
    }
}
/// Fixed IOVA only; the caller owns the requester and permanent buffers.
pub(crate) fn start_selective(r:&mut impl Registers,direction:Direction)->Result<Pending,Error>{
    let (src,dst,dir)=match direction{
        Direction::LoadSource=>(crate::vtd_mapping::IOVA,BUFFER,0),
        Direction::StoreDestination=>(BUFFER,crate::vtd_mapping::IOVA,TO_RAM),
    };
    start_fixed(r,src,dst,dir)
}
fn start_fixed(r:&mut impl Registers,src:u64,dst:u64,dir:u64)->Result<Pending,Error>{
    // Reject invalid internal directions before any device access.
    if dir != 0 && dir != TO_RAM { return Err(Error::Address); }
    if r.read32(ID)!=0x010000ed{return Err(Error::Identity);}
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    // The idle observation is not an ownership witness. Reject identity drift
    // before programming the fixed laboratory DMA command.
    if r.read32(ID)!=0x010000ed{return Err(Error::Identity);}
    // Identity observation may overlap a competing command. Do not stage
    // descriptors if the endpoint is no longer idle.
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    r.write64(SRC,src);
    r.write64(DST,dst);
    r.write64(COUNT,CANARY_BYTES);
    if r.read64(SRC)!=src || r.read64(DST)!=dst || r.read64(COUNT)!=CANARY_BYTES{
        return Err(Error::Readback);
    }
    // Never request an interrupt. Require a live RUN witness, not a stale
    // idle command, and then bounded completion with unchanged direction.
    // Staging is not exclusive ownership. Never launch if the command
    // register already reports a conflicting operation.
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    // Revalidate endpoint identity after descriptor staging, before launch.
    if r.read32(ID)!=0x010000ed{return Err(Error::Identity);}
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    // Identity and status reads can overlap descriptor drift. Revalidate
    // the staged tuple before launch; this is not hardware exclusion.
    if r.read64(SRC)!=src || r.read64(DST)!=dst || r.read64(COUNT)!=CANARY_BYTES {
        return Err(Error::Readback);
    }
    if r.read64(CMD)&!TO_RAM!=0{return Err(Error::Busy);}
    r.write64(CMD,RUN|dir);
    // running() checks CMD before and after descriptor access. Avoid an
    // additional MMIO observation on the short-lived RUN path.
    let pending = Pending{src,dst,dir};
    // A RUN observation alone does not bind the active descriptors.
    if !pending.running(r){return Err(Error::Readback);}
    Ok(pending)
}
// EDU software interrupt registers; QEMU-only, fixed bit, never DMA.
// Caller must own the endpoint and prove a staged, admitted interrupt route.
#[allow(dead_code)]
pub(crate) trait IrqRegisters{
    fn read_irq(&mut self,offset:usize)->u32;
    fn write_irq(&mut self,offset:usize,value:u32);
}
#[allow(dead_code)]
pub(crate) struct IrqProbe{attempted:bool}
#[allow(dead_code)]
impl IrqProbe{
    pub(crate) const fn new()->Self{Self{attempted:false}}
    pub(crate) fn pulse(&mut self,r:&mut impl IrqRegisters,mut authorized:impl FnMut()->bool)->Result<(),Error>{
        if self.attempted{return Err(Error::Busy);}self.attempted=true;
        // Reject absent authority before the first device access.
        if !authorized(){return Err(Error::Busy);}
        if r.read_irq(0)!=0x010000ed{return Err(Error::Identity);}
        if !authorized(){return Err(Error::Busy);}
        if r.read_irq(0x24)!=0{return Err(Error::Busy);}
        if !authorized(){return Err(Error::Busy);}
        if r.read_irq(0)!=0x010000ed{return Err(Error::Identity);}
        if !authorized(){return Err(Error::Busy);}
        if r.read_irq(0x24)!=0{return Err(Error::Busy);}
        // Status observation may overlap authority loss; recheck before raise.
        if !authorized(){return Err(Error::Busy);}
        r.write_irq(0x60,1);
        if !authorized(){return Err(Error::Readback);}
        if r.read_irq(0x24)!=1{return Err(Error::Readback);}
        if !authorized(){return Err(Error::Readback);}
        // Do not acknowledge through an endpoint whose ownership has drifted.
        if r.read_irq(0)!=0x010000ed || !authorized() || r.read_irq(0x24)!=1{return Err(Error::Readback);}
        // Recheck after the last status observation before acknowledgement.
        if !authorized(){return Err(Error::Readback);}
        // This is a device status witness, not CPU interrupt delivery.
        r.write_irq(0x64,1);
        if !authorized(){return Err(Error::Readback);}
        if r.read_irq(0x24)!=0 || !authorized(){return Err(Error::Readback);}
        if r.read_irq(0)!=0x010000ed || !authorized(){return Err(Error::Readback);}
        // Reject a new pending interrupt observed during final ownership validation.
        if r.read_irq(0x24)!=0{return Err(Error::Readback);}
        // A final status read can itself overlap ownership loss.
        if !authorized(){return Err(Error::Readback);}
        // Recheck identity after the final authority observation. This is
        // only a software witness, not exclusive hardware ownership.
        if r.read_irq(0)!=0x010000ed{return Err(Error::Readback);}
        // A final identity read may itself revoke external authority.
        if !authorized(){return Err(Error::Readback);}
        Ok(())
    }
}
// Software-only exclusive gate for a single monitor-owned endpoint.
// All competing callers must share this instance. This does not exclude
// firmware, hardware or MMIO callers that bypass the gate.
#[allow(dead_code)]
pub(crate) struct IrqGate {
    state: core::sync::atomic::AtomicU8,
    quarantine_claimed: core::sync::atomic::AtomicBool,
}
use core::sync::atomic::Ordering;
struct DmaGuard<'a, R, F> { gate: &'a IrqGate, inner: &'a mut R, denied: bool, authorized: F }
impl<R, F: FnMut() -> bool> DmaGuard<'_, R, F> {
    fn reserve(&mut self) -> bool {
        if self.denied || self.gate.state.load(Ordering::Acquire) != 1 { return false; }
        if !(self.authorized)() { self.gate.revoke(); return false; }
        self.gate.state.compare_exchange(1, 1, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }
}
impl<R: Registers, F: FnMut() -> bool> Registers for DmaGuard<'_, R, F> {
    fn read32(&mut self, o: usize) -> u32 {
        if self.reserve() {
            self.inner.read32(o)
        } else { self.denied = true; u32::MAX }
    }
    fn read64(&mut self, o: usize) -> u64 {
        if self.reserve() {
            self.inner.read64(o)
        } else { self.denied = true; u64::MAX }
    }
    fn write64(&mut self, o: usize, v: u64) {
        if self.reserve() {
            self.inner.write64(o, v);
        } else { self.denied = true; }
    }
}
struct DmaTerminal<'a>(&'a IrqGate);
impl Drop for DmaTerminal<'_> {
    fn drop(&mut self) {
        let s = &self.0.state;
        if s.compare_exchange(1, 5, Ordering::AcqRel, Ordering::Acquire) == Err(3) {
            let _ = s.compare_exchange(3, 6, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

#[allow(dead_code)]
impl IrqGate {
    pub(crate) const fn new() -> Self {
        Self { state: core::sync::atomic::AtomicU8::new(0),
            quarantine_claimed: core::sync::atomic::AtomicBool::new(false) }
    }
    // Close admission before a monitor starts hardware teardown. An already
    // admitted operation is not drained by this method; false requires the
    // caller to retain quarantine and obtain independent completion evidence.
    pub(crate) fn revoke(&self) -> bool {
        use core::sync::atomic::Ordering;
        // At most two failed transitions: admission and software completion.
        // Retry if completion wins the race with revocation; never lose a request.
        let mut observed = self.state.load(Ordering::Acquire);
        for _ in 0..3 {
            let target = match observed {
                0 => 2,
                1 => 3,
                4 | 5 => 6,
                _ => return false,
            };
            match self.state.compare_exchange(observed, target, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return observed == 0,
                Err(actual) => observed = actual,
            }
        }
        false
    }
    // DMA and IRQ operations must share the same gate for a single endpoint.
    // This bounded software admission does not certify hardware drain.
    // Unconditional authority is permitted only in host fixtures.
    #[cfg(test)]
    pub(crate) fn dma_selective(&self, r: &mut impl Registers,
        direction: Direction, budget: u32) -> Result<(), Error> {
        self.dma_selective_authorized(r, direction, budget, || true)
    }
    // The independent authority is checked before each atomic reservation.
    // Loss closes admission permanently; prior reservations may still finish.
    pub(crate) fn dma_selective_authorized(&self, r: &mut impl Registers,
        direction: Direction, budget: u32, authorized: impl FnMut() -> bool)
        -> Result<(), Error> {
        if budget == 0 { return Err(Error::Timeout); }
        self.start_dma_authorized(r, direction, authorized)?.finish(budget)
    }
    // Hold the same single-use admission across start and completion.
    // The returned token retains the exclusive software register borrow.
    pub(crate) fn start_dma_authorized<'a, R: Registers, F: FnMut() -> bool>(
        &'a self, r: &'a mut R, direction: Direction, authorized: F,
    ) -> Result<AdmittedDma<'a, R, F>, Error> {
        self.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        let terminal = DmaTerminal(self);
        let mut guarded = DmaGuard { gate: self, inner: r, denied: false, authorized };
        let pending = start_selective(&mut guarded, direction);
        // Preserve terminal launch errors without consulting external authority again.
        // A denied register access is always a readback failure.
        if guarded.denied { return Err(Error::Readback); }
        let pending = pending?;
        if !guarded.reserve() { return Err(Error::Readback); }
        Ok(AdmittedDma { pending, guarded, terminal })
    }
    // A gate is deliberately single-use, even on failure. Re-admission
    // requires an independent monitor-controlled hardware teardown.
    pub(crate) fn pulse(&self, r: &mut impl IrqRegisters,
        mut authorized: impl FnMut() -> bool) -> Result<(), Error> {
        use core::sync::atomic::Ordering;
        self.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        // Reserve each write atomically against revocation. A reservation
        // preceding revocation may still finish; teardown must wait for
        // independent drain evidence. No new reservation follows revocation.
        struct Guarded<'a, R> { gate: &'a IrqGate, inner: &'a mut R, denied: bool }
        impl<R: IrqRegisters> IrqRegisters for Guarded<'_, R> {
            fn read_irq(&mut self, offset: usize) -> u32 {
                if !self.denied && self.gate.state.compare_exchange(1, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    self.inner.read_irq(offset)
                } else {
                    self.denied = true;
                    u32::MAX
                }
            }
            fn write_irq(&mut self, offset: usize, value: u32) {
                if !self.denied && self.gate.state.compare_exchange(1, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    self.inner.write_irq(offset, value);
                } else {
                    self.denied = true;
                }
            }
        }
        let mut guarded = Guarded { gate: self, inner: r, denied: false };
        // If a host-side callback unwinds, close admission without claiming
        // successful completion. On aborting kernels no destructor is promised.
        struct FinishOnUnwind<'a>(&'a IrqGate);
        impl Drop for FinishOnUnwind<'_> {
            fn drop(&mut self) {
                let state = &self.0.state;
                if state.compare_exchange(1, 5, Ordering::AcqRel, Ordering::Acquire) == Err(3) {
                    let _ = state.compare_exchange(3, 6, Ordering::AcqRel, Ordering::Acquire);
                }
            }
        }
        let _finish = FinishOnUnwind(self);
        let result = IrqProbe::new().pulse(&mut guarded, || {
            if self.state.load(Ordering::Acquire) != 1 { return false; }
            if !authorized() {
                self.revoke();
                return false;
            }
            self.state.load(Ordering::Acquire) == 1
        });
        // Linearize successful software completion against a racing revoke.
        // This is not a hardware drain witness and never reopens admission.
        // Failed probes must also observe authority loss before publishing
        // a terminal outcome. Preserve the original error when authority holds.
        let result = if guarded.denied { Err(Error::Readback) } else if result.is_err()
            && self.state.load(Ordering::Acquire) == 1 && !authorized() {
            self.revoke();
            result
        } else { result };
        // Failure is terminal too; neither terminal state proves hardware drain.
        let terminal = if result.is_ok() { 4 } else { 5 };
        match self.state.compare_exchange(1, terminal, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => result,
            Err(3) => {
                // All software MMIO calls have returned; keep revocation sticky.
                let _ = self.state.compare_exchange(3, 6, Ordering::AcqRel, Ordering::Acquire);
                if result.is_ok() { Err(Error::Readback) } else { result }
            }
            Err(_) => Err(Error::Readback),
        }
    }
    // A single atomic snapshot for monitor diagnostics. Revoked or unknown
    // states deliberately expose no completion claim; none proves hardware drain.
    pub(crate) fn software_outcome(&self) -> Option<bool> {
        match self.state.load(core::sync::atomic::Ordering::Acquire) {
            4 => Some(true),
            5 => Some(false),
            _ => None,
        }
    }
    // True only when admission was closed before use or the software
    // operation reached its terminal state, including revoked operations.
    // State 6 is revoked and software-terminal; never infer hardware drain.
    pub(crate) fn software_quiescent(&self) -> bool {
        matches!(self.state.load(core::sync::atomic::Ordering::Acquire), 2 | 4 | 5 | 6)
    }
    // Observe both conditions in one atomic snapshot. Never use separate
    // observations as a hardware teardown or resource reuse certificate.
    pub(crate) fn revoked_software_quiescent(&self) -> bool {
        matches!(self.state.load(core::sync::atomic::Ordering::Acquire), 2 | 6)
    }
    // A sticky request is not evidence that any in-flight MMIO has drained.
    pub(crate) fn revocation_requested(&self) -> bool {
        matches!(self.state.load(core::sync::atomic::Ordering::Acquire), 2 | 3 | 6)
    }
    // A revocation request racing an admitted operation cannot prove drain.
    // Expose only the software admission state, never hardware completion.
    pub(crate) fn admission_consumed(&self) -> bool {
        self.state.load(core::sync::atomic::Ordering::Acquire) != 0
    }
    // Close admission and wait for software return as one monitor operation.
    // Success is deliberately not a hardware drain or reuse certificate.
    pub(crate) fn revoke_and_wait_software(&self, budget: u32) -> Result<(), Error> {
        // Revocation is unconditional; the budget limits observation only.
        self.revoke();
        self.wait_revoked_software(budget)
    }
    // Monitor-side teardown must not run while an admitted MMIO call is active.
    // The callback owns hardware quarantine and must independently prove drain.
    // Its result is not a reusable admission token.
    pub(crate) fn revoke_then_quarantine(
        &self, budget: u32, quarantine: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.revoke_and_wait_software(budget)?;
        // A failed or interrupted teardown is terminal: no second caller
        // may repeat hardware writes without independent monitor recovery.
        use core::sync::atomic::Ordering;
        self.quarantine_claimed.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::Busy)?;
        quarantine()
    }
    // Bounded software-only wait after closing admission. A timeout must
    // retain quarantine; even success requires independent hardware drain.
    pub(crate) fn wait_revoked_software(&self, budget: u32) -> Result<(), Error> {
        for _ in 0..budget {
            // Classify one acquire snapshot per budget unit. A concurrent
            // terminal transition cannot split the two predicates.
            match self.state.load(core::sync::atomic::Ordering::Acquire) {
                2 | 6 => return Ok(()),
                3 => core::hint::spin_loop(),
                _ => return Err(Error::Busy),
            }
        }
        Err(Error::Timeout)
    }
}
// Dropping the token closes software admission, never proves hardware drain.
#[allow(dead_code)]
pub(crate) struct AdmittedDma<'a, R, F> {
    pending: Pending,
    guarded: DmaGuard<'a, R, F>,
    terminal: DmaTerminal<'a>,
}
#[allow(dead_code)]
impl<R: Registers, F: FnMut() -> bool> AdmittedDma<'_, R, F> {
    // Observe an active command under the same admission. A failed witness
    // permanently revokes the token; it is not evidence of hardware drain.
    pub(crate) fn running(&mut self) -> bool {
        // Check authority before the first observation as well as after it.
        if !self.guarded.reserve() {
            self.guarded.gate.revoke();
            return false;
        }
        let active = self.pending.running(&mut self.guarded);
        if !active || self.guarded.denied || !self.guarded.reserve() {
            self.guarded.gate.revoke();
            return false;
        }
        true
    }
    pub(crate) fn finish(self, budget: u32) -> Result<(), Error> {
        let Self { pending, mut guarded, terminal } = self;
        // A zero polling budget cannot certify completion or permit MMIO.
        let result = if budget == 0 { Err(Error::Timeout) } else if !guarded.reserve() {
            Err(Error::Readback)
        } else {
            pending.finish(&mut guarded, budget)
        };
        // A failed completion cannot become successful; do not consult external
        // authority again on a terminal error (including a zero polling budget).
        let result = if result.is_ok() && (guarded.denied || !guarded.reserve()) {
            Err(Error::Readback)
        } else { result };
        match terminal.0.state.compare_exchange(1, if result.is_ok() {4} else {5},
            Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => result,
            Err(_) => Err(Error::Readback),
        }
    }
}
#[cfg(test)]
mod tests{
    #[test]
    fn split_dma_revocation_prevents_all_further_register_access() {
        use core::cell::Cell;
        struct Counted<'a> { inner: Fake, accesses: &'a Cell<usize> }
        impl Registers for Counted<'_> {
            fn read32(&mut self, o: usize) -> u32 {
                self.accesses.set(self.accesses.get() + 1);
                self.inner.read32(o)
            }
            fn read64(&mut self, o: usize) -> u64 {
                self.accesses.set(self.accesses.get() + 1);
                self.inner.read64(o)
            }
            fn write64(&mut self, o: usize, v: u64) {
                self.accesses.set(self.accesses.get() + 1);
                self.inner.write64(o, v);
            }
        }
        let gate = IrqGate::new();
        let accesses = Cell::new(0);
        let mut r = Counted { inner: Fake::new(), accesses: &accesses };
        r.inner.mode = 1;
        let mut token = gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || true).unwrap();
        assert!(token.running());
        let before = accesses.get();
        assert!(!gate.revoke());
        assert!(!token.running());
        assert_eq!(token.finish(2), Err(Error::Readback));
        assert_eq!(accesses.get(), before);
        assert!(gate.revoked_software_quiescent());
    }

    #[test]
    fn split_dma_active_observation_revokes_on_authority_loss() {
        let gate = IrqGate::new();
        let authority = core::cell::Cell::new(true);
        let mut r = Fake::new();
        r.mode = 1;
        let mut token = gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || authority.get()).unwrap();
        assert!(token.running());
        authority.set(false);
        assert!(!token.running());
        authority.set(true);
        assert!(!token.running());
        assert_eq!(token.finish(1), Err(Error::Readback));
        assert!(gate.revoked_software_quiescent());
        assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || panic!("revoked admission consulted authority")), Err(Error::Busy)));
    }

    #[test]
    fn split_dma_abandoned_token_never_reopens_admission() {
        let gate = IrqGate::new();
        let mut r = Fake::new();
        r.mode = 1;
        let token = gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || true).unwrap();
        drop(token);
        assert!(gate.software_quiescent());
        assert_ne!(gate.software_outcome(), Some(true));
        let writes = r.writes.len();
        assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || panic!("abandoned admission consulted authority")), Err(Error::Busy)));
        assert_eq!(r.writes.len(), writes);
    }

    #[test]
    fn split_dma_failed_identity_does_not_reconsult_authority() {
        let gate = IrqGate::new();
        let calls = core::cell::Cell::new(0);
        let mut r = Fake::new();
        r.id = 0;
        assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource, || {
            calls.set(calls.get() + 1);
            assert_eq!(calls.get(), 1, "terminal identity failure consulted authority");
            true
        }), Err(Error::Identity)));
        assert!(r.writes.is_empty());
        assert_eq!(gate.software_outcome(), Some(false));
        assert!(gate.software_quiescent());
    }

    #[test]
    fn split_dma_zero_budget_does_not_consult_authority() {
        let gate = IrqGate::new();
        let forbidden = core::cell::Cell::new(false);
        let mut r = Fake::new();
        r.mode = 1;
        let token = gate.start_dma_authorized(&mut r, Direction::LoadSource, || {
            assert!(!forbidden.get(), "zero budget consulted authority");
            true
        }).unwrap();
        forbidden.set(true);
        assert_eq!(token.finish(0), Err(Error::Timeout));
        assert_eq!(gate.software_outcome(), Some(false));
        assert!(gate.software_quiescent());
    }

    #[test]
    fn split_dma_zero_budget_consumes_admission() {
        let gate = IrqGate::new();
        let mut r = Fake::new();
        r.mode = 1;
        let token = gate.start_dma_authorized(&mut r, Direction::LoadSource, || true).unwrap();
        assert_eq!(token.finish(0), Err(Error::Timeout));
        assert_eq!(gate.software_outcome(), Some(false));
        assert!(gate.software_quiescent());
        assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || panic!("consumed admission consulted authority")), Err(Error::Busy)));
    }

    #[test]
    fn split_dma_authority_loss_between_start_and_finish_is_sticky() {
        let gate = IrqGate::new();
        let authority = core::cell::Cell::new(true);
        let mut r = Fake::new();
        r.mode = 1;
        let token = gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || authority.get()).unwrap();
        authority.set(false);
        assert_eq!(token.finish(1), Err(Error::Readback));
        assert!(gate.revoked_software_quiescent());
        authority.set(true);
        assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource,
            || panic!("consumed admission consulted authority")), Err(Error::Busy)));
    }

    #[test]
    fn split_dma_admission_is_sticky_on_drop_and_revoke() {
        for revoke in [false, true] {
            let gate = IrqGate::new();
            let mut r = Fake::new();
            r.mode = 1;
            let token = gate.start_dma_authorized(&mut r, Direction::LoadSource, || true).unwrap();
            assert!(gate.admission_consumed());
            assert!(!gate.software_quiescent());
            if revoke {
                assert!(!gate.revoke());
                assert_eq!(token.finish(1), Err(Error::Readback));
                assert!(gate.revoked_software_quiescent());
            } else {
                drop(token);
                assert_eq!(gate.software_outcome(), Some(false));
            }
            assert!(gate.software_quiescent());
            assert!(matches!(gate.start_dma_authorized(&mut r, Direction::LoadSource, || true), Err(Error::Busy)));
        }
    }

    #[test]
    fn dma_completion_rejects_identity_loss_during_descriptor_readback() {
        struct Drift { inner: Fake, armed: bool, lost: bool }
        impl Registers for Drift {
            fn read32(&mut self, o: usize) -> u32 {
                if self.lost { 0 } else { self.inner.read32(o) }
            }
            fn read64(&mut self, o: usize) -> u64 {
                let value = self.inner.read64(o);
                if self.armed && o == COUNT { self.lost = true; }
                value
            }
            fn write64(&mut self, o: usize, v: u64) {
                assert!(!self.armed);
                self.inner.write64(o, v);
            }
        }
        let mut r = Drift { inner: Fake::new(), armed: false, lost: false };
        let pending = start_selective(&mut r, Direction::LoadSource).unwrap();
        r.armed = true;
        assert_eq!(pending.finish(&mut r, 3), Err(Error::Readback));
        assert!(r.lost);
    }

    #[test]
    fn dma_descriptor_drift_during_final_identity_prevents_launch() {
        struct Drift { inner: Fake, identities: usize }
        impl Registers for Drift {
            fn read32(&mut self, o: usize) -> u32 {
                self.identities += 1;
                self.inner.read32(o)
            }
            fn read64(&mut self, o: usize) -> u64 {
                if o == SRC && self.identities >= 3 { return 0; }
                self.inner.read64(o)
            }
            fn write64(&mut self, o: usize, v: u64) {
                assert_ne!(o, CMD, "launch with changed descriptor");
                self.inner.write64(o, v);
            }
        }
        let mut r = Drift { inner: Fake::new(), identities: 0 };
        assert_eq!(transfer(&mut r, pair(), Direction::LoadSource, 3), Err(Error::Readback));
        assert_eq!(r.inner.writes.len(), 3);
    }

    #[test]
    fn dma_busy_after_identity_recheck_prevents_staging() {
        struct BusyAfterIdentity { identities: u32 }
        impl Registers for BusyAfterIdentity {
            fn read32(&mut self, o: usize) -> u32 {
                assert_eq!(o, ID);
                self.identities += 1;
                0x010000ed
            }
            fn read64(&mut self, o: usize) -> u64 {
                assert_eq!(o, CMD);
                if self.identities >= 2 { RUN } else { 0 }
            }
            fn write64(&mut self, _: usize, _: u64) {
                panic!("descriptor staging while busy");
            }
        }
        let mut r = BusyAfterIdentity { identities: 0 };
        assert!(matches!(start_selective(&mut r, Direction::LoadSource), Err(Error::Busy)));
        assert_eq!(r.identities, 2);
    }

    #[test]
    fn dma_identity_drift_after_staging_prevents_launch() {
        struct Drift { staged: bool, src: u64, dst: u64, count: u64 }
        impl Registers for Drift {
            fn read32(&mut self, _: usize) -> u32 {
                if self.staged { 0 } else { 0x010000ed }
            }
            fn read64(&mut self, o: usize) -> u64 {
                match o { SRC => self.src, DST => self.dst, COUNT => self.count, CMD => 0, _ => panic!("unexpected read") }
            }
            fn write64(&mut self, o: usize, v: u64) {
                match o { SRC => self.src=v, DST => self.dst=v, COUNT => { self.count=v; self.staged=true; }, _ => panic!("launch after identity drift") }
            }
        }
        let mut r = Drift { staged:false, src:0, dst:0, count:0 };
        assert!(matches!(start_selective(&mut r, Direction::LoadSource), Err(Error::Identity)));
        assert!(r.staged);
    }

    #[test]
    fn irq_failed_identity_rechecks_authority_before_terminal_outcome() {
        struct InvalidIdentity;
        impl IrqRegisters for InvalidIdentity {
            fn read_irq(&mut self, offset: usize) -> u32 {
                assert_eq!(offset, 0);
                0
            }
            fn write_irq(&mut self, _: usize, _: u32) { panic!("unexpected write") }
        }
        let gate = IrqGate::new();
        let mut checks = 0;
        assert_eq!(gate.pulse(&mut InvalidIdentity, || {
            checks += 1;
            checks == 1
        }), Err(Error::Identity));
        assert_eq!(checks, 2);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
    }

    #[test]
    fn dma_failed_identity_preserves_terminal_error_and_consumes_gate() {
        let gate = IrqGate::new();
        let mut r = Fake::new();
        r.id = 0;
        let mut checks = 0;
        assert_eq!(gate.dma_selective_authorized(&mut r, Direction::LoadSource, 1, || {
            checks += 1;
            checks == 1
        }), Err(Error::Identity));
        assert_eq!(checks, 1);
        assert!(r.writes.is_empty());
        assert!(gate.software_quiescent());
        assert_eq!(gate.software_outcome(), Some(false));
        assert_eq!(gate.dma_selective_authorized(&mut r, Direction::LoadSource, 1,
            || panic!("terminal admission reopened")), Err(Error::Busy));
    }

    #[test]
    fn revoked_dma_gate_does_not_consult_authority() {
        struct Forbidden;
        impl Registers for Forbidden {
            fn read32(&mut self, _: usize) -> u32 { panic!("read") }
            fn read64(&mut self, _: usize) -> u64 { panic!("read") }
            fn write64(&mut self, _: usize, _: u64) { panic!("write") }
        }
        let gate = IrqGate::new();
        gate.revoke();
        assert_eq!(gate.dma_selective_authorized(&mut Forbidden, Direction::LoadSource, 1,
            || panic!("authority consulted after revocation")), Err(Error::Busy));
    }

    #[test]
    fn irq_authority_denial_is_sticky_and_blocks_dma() {
        struct Forbidden;
        impl IrqRegisters for Forbidden {
            fn read_irq(&mut self, _: usize) -> u32 { panic!("unauthorized IRQ read") }
            fn write_irq(&mut self, _: usize, _: u32) { panic!("unauthorized IRQ write") }
        }
        impl Registers for Forbidden {
            fn read32(&mut self, _: usize) -> u32 { panic!("unauthorized DMA read") }
            fn read64(&mut self, _: usize) -> u64 { panic!("unauthorized DMA read") }
            fn write64(&mut self, _: usize, _: u64) { panic!("unauthorized DMA write") }
        }
        let gate = IrqGate::new();
        assert_eq!(gate.pulse(&mut Forbidden, || false), Err(Error::Busy));
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
        assert_eq!(gate.dma_selective_authorized(&mut Forbidden, Direction::LoadSource, 1, || true), Err(Error::Busy));
    }

    #[test]
    fn dma_authority_denial_is_terminal_without_device_access() {
        struct Forbidden;
        impl Registers for Forbidden {
            fn read32(&mut self, _: usize) -> u32 { panic!("unauthorized read") }
            fn read64(&mut self, _: usize) -> u64 { panic!("unauthorized read") }
            fn write64(&mut self, _: usize, _: u64) { panic!("unauthorized write") }
        }
        let gate = IrqGate::new();
        assert_eq!(gate.dma_selective_authorized(&mut Forbidden, Direction::LoadSource, 1, || false), Err(Error::Readback));
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
        assert_eq!(gate.dma_selective(&mut Forbidden, Direction::LoadSource, 1), Err(Error::Busy));
    }
    #[test]
    fn shared_gate_revocation_during_dma_identity_blocks_all_writes() {
        struct Revoked<'a>(&'a IrqGate);
        impl Registers for Revoked<'_> {
            fn read32(&mut self, _: usize) -> u32 {
                self.0.revoke();
                0x010000ed
            }
            fn read64(&mut self, _: usize) -> u64 { panic!("read after revoke") }
            fn write64(&mut self, _: usize, _: u64) { panic!("write after revoke") }
        }
        let gate = IrqGate::new();
        let mut r = Revoked(&gate);
        assert!(gate.dma_selective(&mut r, Direction::LoadSource, 3).is_err());
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
        assert_eq!(gate.dma_selective(&mut r, Direction::LoadSource, 3), Err(Error::Busy));
    }

    #[test]
    fn invalid_dma_direction_never_accesses_device() {
        struct Forbidden;
        impl Registers for Forbidden {
            fn read32(&mut self, _: usize) -> u32 { panic!("unexpected read") }
            fn read64(&mut self, _: usize) -> u64 { panic!("unexpected read") }
            fn write64(&mut self, _: usize, _: u64) { panic!("unexpected write") }
        }
        for dir in [RUN, RUN | TO_RAM, 4, u64::MAX] {
            assert!(matches!(start_fixed(&mut Forbidden, 0x100000, BUFFER, dir), Err(Error::Address)));
        }
    }

    #[test]
    fn dma_launch_uses_two_active_command_observations() {
        struct ShortRun { launched: bool, active_reads: u32 }
        impl Registers for ShortRun {
            fn read32(&mut self, _: usize) -> u32 { 0x010000ed }
            fn read64(&mut self, offset: usize) -> u64 {
                match offset {
                    SRC => 0x100000,
                    DST => BUFFER,
                    COUNT => CANARY_BYTES,
                    CMD => {
                        if !self.launched { return 0; }
                        self.active_reads += 1;
                        if self.active_reads <= 2 { RUN } else { 0 }
                    }
                    _ => panic!("unexpected register"),
                }
            }
            fn write64(&mut self, offset: usize, _: u64) {
                if offset == CMD { assert!(!self.launched); self.launched = true; }
            }
        }
        let mut r = ShortRun { launched: false, active_reads: 0 };
        let pending = start_fixed(&mut r, 0x100000, BUFFER, 0).unwrap();
        assert_eq!(r.active_reads, 2);
        assert_eq!(pending.finish(&mut r, 1), Ok(()));
    }

    #[test]
    fn dma_launch_rejects_descriptor_drift_after_run() {
        struct Drift { launched: bool }
        impl Registers for Drift {
            fn read32(&mut self, _: usize) -> u32 { 0x010000ed }
            fn read64(&mut self, offset: usize) -> u64 {
                match offset {
                    SRC => if self.launched { 0x101000 } else { 0x100000 },
                    DST => BUFFER,
                    COUNT => CANARY_BYTES,
                    CMD => if self.launched { RUN } else { 0 },
                    _ => panic!("unexpected register"),
                }
            }
            fn write64(&mut self, offset: usize, _: u64) {
                if offset == CMD { assert!(!self.launched); self.launched = true; }
            }
        }
        let mut r = Drift { launched: false };
        assert!(matches!(start_fixed(&mut r, 0x100000, BUFFER, 0), Err(Error::Readback)));
        assert!(r.launched);
    }

    #[test]
    fn dma_running_rejects_idle_before_descriptor_access() {
        struct Idle;
        impl Registers for Idle {
            fn read32(&mut self, _: usize) -> u32 { panic!("idle identity access"); }
            fn read64(&mut self, offset: usize) -> u64 {
                assert_eq!(offset, CMD);
                0
            }
            fn write64(&mut self, _: usize, _: u64) { panic!("witness must not write"); }
        }
        let pending = Pending { src: 0x100000, dst: BUFFER, dir: 0 };
        assert!(!pending.running(&mut Idle));
    }

    #[test]
    fn dma_completion_rejects_restart_during_descriptor_readback() {
        struct Restart { reads: u32 }
        impl Registers for Restart {
            fn read32(&mut self, _: usize) -> u32 { 0x010000ed }
            fn read64(&mut self, offset: usize) -> u64 {
                match offset {
                    SRC => 0x100000,
                    DST => BUFFER,
                    COUNT => CANARY_BYTES,
                    CMD => { self.reads += 1; if self.reads == 1 { 0 } else { RUN } }
                    _ => panic!("unexpected register"),
                }
            }
            fn write64(&mut self, _: usize, _: u64) { panic!("completion must not write"); }
        }
        let mut r = Restart { reads: 0 };
        let pending = Pending { src: 0x100000, dst: BUFFER, dir: 0 };
        assert_eq!(pending.finish(&mut r, 1), Err(Error::Readback));
        assert_eq!(r.reads, 2);
    }

    #[test]
    fn irq_gate_quarantine_unwind_cannot_reopen_or_repeat_teardown() {
        let gate = IrqGate::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = gate.revoke_then_quarantine(1, || panic!("teardown interrupted"));
        }));
        assert!(result.is_err());
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
        assert_eq!(gate.revoke_then_quarantine(1, || panic!("duplicate teardown")), Err(Error::Busy));
        assert_eq!(gate.pulse(&mut IrqFake { status: 0, writes: Vec::new(), stuck: false },
            || panic!("revoked admission")), Err(Error::Busy));
    }
    #[test]
    fn irq_gate_zero_budget_closes_admission_without_quarantine() {
        let gate = IrqGate::new();
        assert_eq!(gate.revoke_then_quarantine(0, || panic!("zero budget teardown")), Err(Error::Timeout));
        assert!(gate.admission_consumed());
        assert!(gate.revocation_requested());
        assert_eq!(gate.revoke_then_quarantine(1, || Ok(())), Ok(()));
        assert_eq!(gate.revoke_then_quarantine(1, || panic!("duplicate quarantine")), Err(Error::Busy));
    }
    #[test]
    fn irq_gate_unwind_closes_admission_without_success() {
        for revoke in [false, true] {
            let gate = IrqGate::new();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut bus = IrqFake { status: 0, writes: Vec::new(), stuck: false };
                let _ = gate.pulse(&mut bus, || {
                    if revoke { gate.revoke(); }
                    panic!("authority callback unwind");
                });
            }));
            assert!(result.is_err());
            assert!(gate.software_quiescent());
            assert_eq!(gate.software_outcome(), if revoke { None } else { Some(false) });
            assert_eq!(gate.revoke_and_wait_software(1), Ok(()));
            assert!(gate.revoked_software_quiescent());
        }
    }
    #[test]
    fn irq_gate_quarantine_claim_is_terminal_even_on_failure() {
        let gate = IrqGate::new();
        assert_eq!(gate.revoke_then_quarantine(1, || {
            assert_eq!(gate.revoke_then_quarantine(1, || panic!("nested teardown")), Err(Error::Busy));
            Err(Error::Readback)
        }), Err(Error::Readback));
        assert_eq!(gate.revoke_then_quarantine(1, || panic!("repeated teardown")), Err(Error::Busy));
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
    }
    #[test]
    fn irq_gate_quarantine_callback_requires_software_return() {
        use core::sync::atomic::Ordering;
        let gate = IrqGate::new();
        gate.state.store(1, Ordering::Release);
        assert_eq!(gate.revoke_then_quarantine(1, || panic!("active MMIO")), Err(Error::Timeout));
        assert!(gate.revocation_requested());
        gate.state.store(6, Ordering::Release);
        assert_eq!(gate.revoke_then_quarantine(1, || Err(Error::Readback)), Err(Error::Readback));
        assert_eq!(gate.software_outcome(), None);
        assert_eq!(gate.revoke_then_quarantine(0, || panic!("zero budget")), Err(Error::Timeout));
    }
    #[test]
    fn irq_probe_second_identity_authority_loss_is_busy_not_identity() {
        use core::cell::Cell;
        struct Drift<'a> { authority: &'a Cell<bool>, identities: u8 }
        impl IrqRegisters for Drift<'_> {
            fn read_irq(&mut self, offset: usize) -> u32 {
                assert!(self.authority.get());
                match offset {
                    0 => {
                        self.identities += 1;
                        if self.identities == 2 { self.authority.set(false); }
                        0x010000ed
                    }
                    0x24 => 0,
                    _ => panic!("unexpected register"),
                }
            }
            fn write_irq(&mut self, _: usize, _: u32) { panic!("unauthorized write"); }
        }
        let authority = Cell::new(true);
        let mut r = Drift { authority: &authority, identities: 0 };
        assert_eq!(IrqProbe::new().pulse(&mut r, || authority.get()), Err(Error::Busy));
        assert_eq!(r.identities, 2);
    }
    #[test]
    fn irq_gate_revoke_and_wait_closes_admission_even_on_timeout() {
        let gate = IrqGate::new();
        assert_eq!(gate.revoke_and_wait_software(0), Err(Error::Timeout));
        assert!(gate.revocation_requested());
        assert!(gate.admission_consumed());
        assert_eq!(gate.revoke_and_wait_software(1), Ok(()));
        assert_eq!(gate.software_outcome(), None);
    }

    #[test]
    fn irq_gate_wait_classifies_every_atomic_state() {
        use core::sync::atomic::Ordering;
        let gate = IrqGate::new();
        for state in 0u8..=u8::MAX {
            gate.state.store(state, Ordering::Release);
            let expected = match state {
                2 | 6 => Ok(()),
                3 => Err(Error::Timeout),
                _ => Err(Error::Busy),
            };
            assert_eq!(gate.wait_revoked_software(1), expected);
            assert_eq!(gate.wait_revoked_software(0), Err(Error::Timeout));
        }
    }
    #[test]
    fn irq_gate_bounded_wait_requires_revocation_and_software_return() {
        let gate = IrqGate::new();
        assert_eq!(gate.wait_revoked_software(1), Err(Error::Busy));
        assert_eq!(gate.wait_revoked_software(0), Err(Error::Timeout));
        assert_eq!(gate.pulse(&mut IrqFake{status:0,writes:Vec::new(),stuck:false}, || {
            assert!(!gate.revoke());
            assert_eq!(gate.wait_revoked_software(3), Err(Error::Timeout));
            false
        }), Err(Error::Busy));
        assert_eq!(gate.wait_revoked_software(1), Ok(()));
        assert_eq!(gate.wait_revoked_software(0), Err(Error::Timeout));
        assert_eq!(gate.software_outcome(), None);
    }

    #[test]
    fn irq_gate_reentrant_admission_during_authorization_is_denied() {
        struct Forbidden;
        impl IrqRegisters for Forbidden {
            fn read_irq(&mut self, _: usize) -> u32 { panic!("nested MMIO read") }
            fn write_irq(&mut self, _: usize, _: u32) { panic!("nested MMIO write") }
        }
        let gate = IrqGate::new();
        let mut calls = 0;
        assert_eq!(gate.pulse(&mut Forbidden, || {
            calls += 1;
            assert_eq!(gate.pulse(&mut Forbidden, || panic!("nested authorization")), Err(Error::Busy));
            assert!(!gate.revoke());
            true
        }), Err(Error::Busy));
        assert_eq!(calls, 1);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(), None);
    }
    #[test]fn irq_probe_status_reads_cannot_authorize_followup_identity(){
        use core::cell::Cell;
        struct Drift<'a>{authority:&'a Cell<bool>,status:u32,reads:usize,fail:usize}
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                assert!(self.authority.get());
                if o==0{return 0x010000ed;}
                assert_eq!(o,0x24);
                self.reads+=1;
                if self.reads==self.fail{self.authority.set(false);}
                self.status
            }
            fn write_irq(&mut self,o:usize,v:u32){
                assert!(self.authority.get());assert_eq!((o,v),(0x60,1));self.status=1;
            }
        }
        for fail in [1,3]{
            let authority=Cell::new(true);
            let mut r=Drift{authority:&authority,status:0,reads:0,fail};
            assert!(IrqProbe::new().pulse(&mut r,||authority.get()).is_err());
            assert_eq!(r.reads,fail);
        }
    }
    #[test]fn irq_probe_authority_lost_during_ack_denies_readback(){
        use core::cell::Cell;
        struct Drift<'a>{authority:&'a Cell<bool>,status:u32}
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                assert!(self.authority.get(),"read after authority loss");
                match o{0=>0x010000ed,0x24=>self.status,_=>panic!("unexpected register")}
            }
            fn write_irq(&mut self,o:usize,v:u32){
                assert!(self.authority.get());
                assert_eq!(v,1);
                match o{0x60=>self.status=1,0x64=>{self.status=0;self.authority.set(false);},_=>panic!("unexpected register")}
            }
        }
        let authority=Cell::new(true);
        assert_eq!(IrqProbe::new().pulse(&mut Drift{authority:&authority,status:0},||authority.get()),Err(Error::Readback));
    }
    #[test]fn irq_probe_authority_lost_during_raise_denies_readback(){
        use core::cell::Cell;
        struct Drift<'a>(&'a Cell<bool>);
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                assert!(self.0.get(),"read after authority loss");
                match o{0=>0x010000ed,0x24=>0,_=>panic!("unexpected register")}
            }
            fn write_irq(&mut self,o:usize,v:u32){
                assert_eq!((o,v),(0x60,1));
                assert!(self.0.replace(false));
            }
        }
        let authority=Cell::new(true);
        assert_eq!(IrqProbe::new().pulse(&mut Drift(&authority),||authority.get()),Err(Error::Readback));
    }
    #[test]fn irq_probe_authority_lost_during_identity_read_denies_next_read(){
        use core::cell::Cell;
        struct Drift<'a>(&'a Cell<bool>);
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                assert_eq!(o,0);
                assert!(self.0.replace(false));
                0x010000ed
            }
            fn write_irq(&mut self,_:usize,_:u32){panic!("unauthorized write")}
        }
        let authority=Cell::new(true);
        let mut p=IrqProbe::new();
        assert_eq!(p.pulse(&mut Drift(&authority),||authority.get()),Err(Error::Busy));
    }
    #[test]fn irq_gate_revocation_during_reserved_read_blocks_followup_access(){
        struct Racing<'a>{gate:&'a IrqGate,reads:usize}
        impl IrqRegisters for Racing<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                self.reads+=1;
                assert_eq!(self.reads,1);
                assert_eq!(o,0);
                assert!(!self.gate.revoke());
                assert!(!self.gate.revoked_software_quiescent());
                0x010000ed
            }
            fn write_irq(&mut self,_:usize,_:u32){panic!("write after revoked read")}
        }
        let gate=IrqGate::new();
        let mut r=Racing{gate:&gate,reads:0};
        assert!(gate.pulse(&mut r,||true).is_err());
        assert_eq!(r.reads,1);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(),None);
    }
    #[test]fn irq_gate_initial_authority_denial_never_touches_registers(){
        struct Forbidden;
        impl IrqRegisters for Forbidden {
            fn read_irq(&mut self,_:usize)->u32{panic!("unauthorized read")}
            fn write_irq(&mut self,_:usize,_:u32){panic!("unauthorized write")}
        }
        let gate=IrqGate::new();
        assert_eq!(gate.pulse(&mut Forbidden,||false),Err(Error::Busy));
        assert_eq!(gate.software_outcome(), None);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.pulse(&mut Forbidden,||true),Err(Error::Busy));
    }
    #[test]fn irq_gate_revocation_before_admission_never_touches_registers(){
        struct Forbidden;
        impl IrqRegisters for Forbidden {
            fn read_irq(&mut self,_:usize)->u32{panic!("revoked read")}
            fn write_irq(&mut self,_:usize,_:u32){panic!("revoked write")}
        }
        let gate=IrqGate::new();
        assert!(gate.revoke());
        for _ in 0..8 {
            assert_eq!(gate.pulse(&mut Forbidden,||panic!("revoked authorization")),Err(Error::Busy));
            assert!(gate.revoked_software_quiescent());
            assert_eq!(gate.software_outcome(),None);
        }
    }
    #[test]fn irq_gate_revocation_during_reserved_write_waits_for_software_return(){
        struct Racing<'a>{gate:&'a IrqGate,inner:IrqFake}
        impl IrqRegisters for Racing<'_>{
            fn read_irq(&mut self,o:usize)->u32{self.inner.read_irq(o)}
            fn write_irq(&mut self,o:usize,v:u32){
                assert_eq!(o,0x60);
                assert!(!self.gate.revoke());
                assert!(!self.gate.revoked_software_quiescent());
                self.inner.write_irq(o,v);
            }
        }
        let gate=IrqGate::new();
        let mut r=Racing{gate:&gate,inner:IrqFake{status:0,writes:Vec::new(),stuck:false}};
        assert!(gate.pulse(&mut r,||true).is_err());
        assert_eq!(r.inner.writes,[(0x60,1)]);
        assert_eq!(r.inner.status,1);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(),None);
        assert_eq!(gate.pulse(&mut r,||panic!("revoked admission")),Err(Error::Busy));
    }
    #[test]fn irq_gate_concurrent_real_pulse_drains_after_revocation(){
        use std::{sync::mpsc::sync_channel,time::Duration};
        let gate=IrqGate::new();
        let (entered_tx,entered_rx)=sync_channel(1);
        let (release_tx,release_rx)=sync_channel(1);
        let deadline=Duration::from_secs(5);
        std::thread::scope(|scope|{
            let gate_ref=&gate;
            let worker=scope.spawn(move ||{
                let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
                let result=gate_ref.pulse(&mut r,||{
                    entered_tx.try_send(()).expect("unexpected repeated authorization");
                    release_rx.recv_timeout(deadline).expect("revocation rendezvous timed out");
                    true
                });
                (result,r.writes.len())
            });
            entered_rx.recv_timeout(deadline).expect("admission rendezvous timed out");
            let revoked_before_admission=gate.revoke();
            let premature_quiescence=gate.revoked_software_quiescent();
            release_tx.try_send(()).expect("worker rendezvous unavailable");
            let (result,writes)=worker.join().unwrap();
            assert!(!revoked_before_admission);
            assert!(!premature_quiescence);
            assert!(result.is_err());
            assert_eq!(writes,0);
        });
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(),None);
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||panic!("revoked gate reopened")),Err(Error::Busy));
    }
    #[test]fn irq_gate_revoked_quiescence_requires_both_conditions(){
        use core::sync::atomic::Ordering;
        let gate=IrqGate::new();
        for state in 0..=u8::MAX {
            gate.state.store(state,Ordering::Release);
            assert_eq!(gate.revoked_software_quiescent(),matches!(state,2|6));
        }
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||{
            assert!(!gate.revoked_software_quiescent());
            assert!(!gate.revoke());
            assert!(!gate.revoked_software_quiescent());
            false
        }),Err(Error::Busy));
        assert!(gate.revoked_software_quiescent());
        assert!(r.writes.is_empty());
    }
    #[test]fn irq_gate_quiescence_never_implies_revoked_inflight_completion(){
        let gate=IrqGate::new();
        assert!(!gate.software_quiescent());
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||{
            assert!(!gate.software_quiescent());
            assert!(!gate.revoke());
            assert!(!gate.software_quiescent());
            false
        }),Err(Error::Busy));
        assert!(gate.software_quiescent());
        assert!(gate.revocation_requested());
        assert_eq!(gate.software_outcome(),None);
        assert_eq!(gate.pulse(&mut r,||panic!("revoked gate reopened")),Err(Error::Busy));
        let unused=IrqGate::new();
        assert!(unused.revoke());
        assert!(unused.software_quiescent());
        for allowed in [false,true] {
            let g=IrqGate::new();
            assert_eq!(g.pulse(&mut r,||allowed).is_ok(),allowed);
            assert!(g.software_quiescent());
            assert!(!g.revoke());
            assert!(g.software_quiescent());
            assert!(g.revocation_requested());
            assert_eq!(g.software_outcome(),None);
        }
    }
    #[test]fn irq_gate_outcome_is_conservative_across_revocation(){
        for allowed in [false,true] {
            let gate=IrqGate::new();
            let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
            assert_eq!(gate.software_outcome(),None);
            let result=gate.pulse(&mut r,||{
                assert_eq!(gate.software_outcome(),None);
                allowed
            });
            assert_eq!(result.is_ok(),allowed);
            assert_eq!(gate.software_outcome(),if allowed { Some(true) } else { None });
            assert_eq!(gate.revoked_software_quiescent(), !allowed);
            assert!(!gate.revoke());
            assert_eq!(gate.software_outcome(),None);
            assert!(gate.revocation_requested());
        }
        let gate=IrqGate::new();
        assert!(gate.revoke());
        assert_eq!(gate.software_outcome(),None);
    }
    #[test]fn irq_gate_concurrent_completion_never_loses_revocation(){
        for _ in 0..64 {
            let gate=IrqGate::new();
            gate.state.store(1,core::sync::atomic::Ordering::Release);
            std::thread::scope(|scope|{
                scope.spawn(||{
                    let _=gate.state.compare_exchange(1,4,
                        core::sync::atomic::Ordering::AcqRel,
                        core::sync::atomic::Ordering::Acquire);
                });
                assert!(!gate.revoke());
            });
            assert!(gate.revocation_requested());
        }
    }
    #[test]fn irq_gate_latches_revocation_even_if_authority_returns_true(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert!(!gate.revocation_requested());
        assert_eq!(gate.pulse(&mut r,||{
            assert!(!gate.revoke());
            assert!(gate.revocation_requested());
            true
        }),Err(Error::Busy));
        assert!(r.writes.is_empty());
        assert!(gate.revocation_requested());
        assert!(!gate.revoke());
        assert!(gate.revocation_requested());
    }
    #[test]fn irq_gate_success_is_terminal_but_not_hardware_drain(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||true),Ok(()));
        assert_eq!(gate.state.load(core::sync::atomic::Ordering::Acquire),4);
        assert!(!gate.revocation_requested());
        assert!(!gate.revoke());
        assert!(gate.revocation_requested());
        assert_eq!(gate.pulse(&mut r,||panic!("terminal gate reopened")),Err(Error::Busy));
        assert_eq!(r.writes.len(),2);
    }
    #[test]fn irq_gate_admission_state_is_monotonic(){
        let gate=IrqGate::new();
        assert!(!gate.admission_consumed());
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||{
            assert!(gate.admission_consumed());
            true
        }),Ok(()));
        assert!(gate.admission_consumed());
        assert!(!gate.revoke());
        assert!(gate.admission_consumed());
        let revoked=IrqGate::new();
        assert!(revoked.revoke());
        assert!(revoked.admission_consumed());
    }
    #[test]fn irq_gate_revocation_before_admission_denies_all_access(){
        struct Forbidden;
        impl IrqRegisters for Forbidden {
            fn read_irq(&mut self, _:usize)->u32 { panic!("revoked gate read") }
            fn write_irq(&mut self, _:usize, _:u32) { panic!("revoked gate write") }
        }
        let gate=IrqGate::new();
        assert!(gate.revoke());
        assert!(!gate.revoke());
        assert_eq!(gate.pulse(&mut Forbidden, ||panic!("revoked authority")),Err(Error::Busy));
    }
    #[test]fn irq_gate_revocation_during_admission_cannot_claim_drain(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||{
            assert!(!gate.revoke());
            false
        }),Err(Error::Busy));
        assert!(r.writes.is_empty());
        assert!(!gate.revoke());
        assert_eq!(gate.pulse(&mut r,||panic!("reopened")),Err(Error::Busy));
    }
    #[test]fn irq_gate_denies_reentrant_and_later_callers(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        let mut other=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||{
            assert_eq!(gate.pulse(&mut other,||panic!("competing authority")),Err(Error::Busy));
            true
        }),Ok(()));
        assert!(other.writes.is_empty());
        assert_eq!(gate.pulse(&mut other,||true),Err(Error::Busy));
        assert!(other.writes.is_empty());
    }
    #[test]fn irq_gate_failure_never_reopens_admission(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        assert_eq!(gate.pulse(&mut r,||false),Err(Error::Busy));
        assert_eq!(gate.pulse(&mut r,||panic!("failed gate reopened")),Err(Error::Busy));
        assert!(r.writes.is_empty());
        assert_eq!(gate.state.load(core::sync::atomic::Ordering::Acquire),6);
        assert!(gate.revoked_software_quiescent());
        assert!(!gate.revoke());
        assert!(gate.revocation_requested());
    }

    #[test]fn irq_gate_failed_ack_is_terminal_and_revocable(){
        let gate=IrqGate::new();
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:true};
        assert_eq!(gate.pulse(&mut r,||true),Err(Error::Readback));
        assert_eq!(gate.state.load(core::sync::atomic::Ordering::Acquire),5);
        assert!(!gate.revoke());
        assert!(gate.revocation_requested());
        assert_eq!(gate.pulse(&mut r,||panic!("failed gate reopened")),Err(Error::Busy));
        assert_eq!(r.writes.len(),2);
    }

    #[test]fn irq_gate_denies_write_after_revocation_during_status_read(){
        struct Racing<'a>{gate:&'a IrqGate,inner:IrqFake,reads:u32,revoke_at:u32}
        impl IrqRegisters for Racing<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                if o==0x24{
                    self.reads+=1;
                    if self.reads==self.revoke_at{assert!(!self.gate.revoke());}
                }
                self.inner.read_irq(o)
            }
            fn write_irq(&mut self,o:usize,v:u32){self.inner.write_irq(o,v);}
        }
        for (revoke_at,expected) in [(2,0),(4,1)]{
            let gate=IrqGate::new();
            let mut r=Racing{gate:&gate,inner:IrqFake{status:0,writes:Vec::new(),stuck:false},reads:0,revoke_at};
            assert!(gate.pulse(&mut r,||true).is_err());
            assert_eq!(r.inner.writes.len(),expected);
            assert!(gate.revocation_requested());
        }
    }

    #[test]fn irq_gate_stops_new_reads_after_revocation(){
        struct Racing<'a>{gate:&'a IrqGate,reads:u32}
        impl IrqRegisters for Racing<'_>{
            fn read_irq(&mut self,_:usize)->u32{
                self.reads+=1;
                assert_eq!(self.reads,1);
                assert!(!self.gate.revoke());
                0x010000ed
            }
            fn write_irq(&mut self,_:usize,_:u32){panic!("revoked write")}
        }
        let gate=IrqGate::new();
        let mut r=Racing{gate:&gate,reads:0};
        assert!(gate.pulse(&mut r,||true).is_err());
        assert_eq!(r.reads,1);
        assert!(gate.revocation_requested());
    }
    use super::*;
    struct Fake{id:u32,values:[u64;4],writes:Vec<(usize,u64)>,reads:u8,mode:u8}
    impl Fake{fn new()->Self{Self{id:0x010000ed,values:[0;4],writes:Vec::new(),reads:0,mode:0}}}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{assert_eq!(o,ID);self.id}
        fn read64(&mut self,o:usize)->u64{
            let i=(o-SRC)/8;
            if o==CMD && self.values[i]&RUN!=0{
                self.reads+=1;
                if self.mode!=1 && self.reads>=3{self.values[i]&=!RUN;}
            }
            if o==COUNT && self.mode==2{0}else{self.values[i]}
        }
        fn write64(&mut self,o:usize,v:u64){
            self.writes.push((o,v));
            if o==CMD && self.mode==3{return;}
            self.values[(o-SRC)/8]=v;
            if o==CMD{self.reads=0;}
        }
    }
    struct IrqFake{status:u32,writes:Vec<(usize,u32)>,stuck:bool}
    impl IrqRegisters for IrqFake{
        fn read_irq(&mut self,o:usize)->u32{match o{0=>0x010000ed,0x24=>self.status,_=>panic!()}}
        fn write_irq(&mut self,o:usize,v:u32){self.writes.push((o,v));match o{0x60=>self.status|=v,0x64=>if !self.stuck{self.status&=!v},_=>panic!()}}
    }
    #[test]fn irq_probe_is_single_use_and_requires_clear_status(){
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};let mut p=IrqProbe::new();
        assert_eq!(p.pulse(&mut r,||true),Ok(()));assert_eq!(r.writes,[(0x60,1),(0x64,1)]);
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
        let mut p=IrqProbe::new();r.writes.clear();r.status=2;
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));assert!(r.writes.is_empty());
    }
    #[test]fn irq_probe_denies_lost_authority_and_failed_ack(){
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:true};let mut p=IrqProbe::new();let mut n=0;
        assert!(p.pulse(&mut r,||{n+=1;n==1}).is_err());assert!(r.writes.is_empty());
        let mut p=IrqProbe::new();assert_eq!(p.pulse(&mut r,||true),Err(Error::Readback));
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_does_not_ack_after_authority_loss(){
        let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
        let mut p=IrqProbe::new();
        // Revoke on the first authorization observation after the raise,
        // independently of the number of pre-raise checks.
        let raised=core::cell::Cell::new(false);
        struct RaiseWitness<'a>{inner:&'a mut IrqFake,raised:&'a core::cell::Cell<bool>}
        impl IrqRegisters for RaiseWitness<'_>{
            fn read_irq(&mut self,o:usize)->u32{self.inner.read_irq(o)}
            fn write_irq(&mut self,o:usize,v:u32){
                self.inner.write_irq(o,v);
                if o==0x60{self.raised.set(true);}
            }
        }
        assert_eq!(p.pulse(&mut RaiseWitness{inner:&mut r,raised:&raised},||!raised.get()),Err(Error::Readback));
        assert!(raised.get());
        assert_eq!(r.writes,[(0x60,1)]);
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_status_drift_before_ack(){
        struct Drift{reads:u32,writes:Vec<(usize,u32)>}
        impl IrqRegisters for Drift{
            fn read_irq(&mut self,o:usize)->u32{
                match o{0=>0x010000ed,0x24=>{self.reads+=1;match self.reads{1|2=>0,3=>1,_=>3}},_=>panic!()}
            }
            fn write_irq(&mut self,o:usize,v:u32){self.writes.push((o,v));}
        }
        let mut r=Drift{reads:0,writes:Vec::new()};
        let mut p=IrqProbe::new();
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Readback));
        assert_eq!(r.writes,[(0x60,1)]);
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_status_drift_before_raise(){
        struct Drift{reads:u32,writes:Vec<(usize,u32)>}
        impl IrqRegisters for Drift{
            fn read_irq(&mut self,o:usize)->u32{
                match o{0=>0x010000ed,0x24=>{self.reads+=1;if self.reads==1{0}else{2}},_=>panic!()}
            }
            fn write_irq(&mut self,o:usize,v:u32){self.writes.push((o,v));}
        }
        let mut r=Drift{reads:0,writes:Vec::new()};
        let mut p=IrqProbe::new();
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
        assert!(r.writes.is_empty());
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_pending_status_during_final_validation(){
        struct Drift{reads:u32,writes:Vec<(usize,u32)>}
        impl IrqRegisters for Drift{
            fn read_irq(&mut self,o:usize)->u32{
                match o{0=>0x010000ed,0x24=>{self.reads+=1;match self.reads{1|2|5=>0,3|4=>1,_=>2}},_=>panic!()}
            }
            fn write_irq(&mut self,o:usize,v:u32){self.writes.push((o,v));}
        }
        let mut r=Drift{reads:0,writes:Vec::new()};
        let mut p=IrqProbe::new();
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Readback));
        assert_eq!(r.writes,[(0x60,1),(0x64,1)]);
        assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_identity_drift_at_each_checkpoint(){
        struct Drift{inner:IrqFake,reads:u32,fail_at:u32}
        impl IrqRegisters for Drift{
            fn read_irq(&mut self,o:usize)->u32{
                if o==0{self.reads+=1;if self.reads==self.fail_at{return u32::MAX;}}
                self.inner.read_irq(o)
            }
            fn write_irq(&mut self,o:usize,v:u32){self.inner.write_irq(o,v);}
        }
        for fail_at in 1..=5{
            let mut r=Drift{inner:IrqFake{status:0,writes:Vec::new(),stuck:false},reads:0,fail_at};
            let mut p=IrqProbe::new();
            assert!(p.pulse(&mut r,||true).is_err());
            assert_eq!(r.inner.writes.len(),match fail_at{1|2=>0,3=>1,_=>2});
            assert_eq!(p.pulse(&mut r,||true),Err(Error::Busy));
        }
    }
    #[test]fn irq_gate_final_identity_read_revocation_cannot_report_success(){
        struct Revoke<'a>{inner:IrqFake,reads:u32,gate:&'a IrqGate}
        impl IrqRegisters for Revoke<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                if o==0{
                    self.reads+=1;
                    if self.reads==5{self.gate.revoke();}
                }
                self.inner.read_irq(o)
            }
            fn write_irq(&mut self,o:usize,v:u32){self.inner.write_irq(o,v);}
        }
        let gate=IrqGate::new();
        let mut r=Revoke{inner:IrqFake{status:0,writes:Vec::new(),stuck:false},reads:0,gate:&gate};
        assert_eq!(gate.pulse(&mut r,||true),Err(Error::Readback));
        assert_eq!(r.reads,5);
        assert_eq!(r.inner.writes.len(),2);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.software_outcome(),None);
        assert_eq!(gate.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_authority_loss_during_prewrite_status_reads(){
        use core::cell::Cell;
        struct Drift<'a>{inner:IrqFake,reads:u32,fail_at:u32,authority:&'a Cell<bool>}
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                if o==0x24{
                    self.reads+=1;
                    if self.reads==self.fail_at{self.authority.set(false);}
                }
                self.inner.read_irq(o)
            }
            fn write_irq(&mut self,o:usize,v:u32){self.inner.write_irq(o,v);}
        }
        for fail_at in [2,4]{
            let authority=Cell::new(true);
            let mut r=Drift{inner:IrqFake{status:0,writes:Vec::new(),stuck:false},reads:0,fail_at,authority:&authority};
            let gate=IrqGate::new();
            assert!(gate.pulse(&mut r,||authority.get()).is_err());
            assert_eq!(r.inner.writes.len(),if fail_at==2{0}else{1});
            assert_eq!(gate.software_outcome(), None);
        assert!(gate.revoked_software_quiescent());
            assert_eq!(gate.pulse(&mut r,||true),Err(Error::Busy));
        }
    }
    #[test]fn irq_probe_rejects_authority_loss_during_final_status_read(){
        use core::cell::Cell;
        struct Drift<'a>{inner:IrqFake,reads:u32,authority:&'a Cell<bool>}
        impl IrqRegisters for Drift<'_>{
            fn read_irq(&mut self,o:usize)->u32{
                if o==0x24{
                    self.reads+=1;
                    if self.reads==6{self.authority.set(false);}
                }
                self.inner.read_irq(o)
            }
            fn write_irq(&mut self,o:usize,v:u32){self.inner.write_irq(o,v);}
        }
        let authority=Cell::new(true);
        let mut r=Drift{inner:IrqFake{status:0,writes:Vec::new(),stuck:false},reads:0,authority:&authority};
        let gate=IrqGate::new();
        assert_eq!(gate.pulse(&mut r,||authority.get()),Err(Error::Readback));
        assert_eq!(r.inner.writes,[(0x60,1),(0x64,1)]);
        assert_eq!(gate.software_outcome(), None);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.pulse(&mut r,||true),Err(Error::Busy));
    }
    #[test]
    fn irq_probe_final_identity_read_loses_external_authority() {
        use core::cell::Cell;
        struct Drift<'a> { inner: IrqFake, reads: u32, authority: &'a Cell<bool> }
        impl IrqRegisters for Drift<'_> {
            fn read_irq(&mut self, offset: usize) -> u32 {
                if offset == 0 {
                    self.reads += 1;
                    if self.reads == 5 { self.authority.set(false); }
                }
                self.inner.read_irq(offset)
            }
            fn write_irq(&mut self, offset: usize, value: u32) {
                self.inner.write_irq(offset, value);
            }
        }
        let authority = Cell::new(true);
        let mut r = Drift { inner: IrqFake { status: 0, writes: Vec::new(), stuck: false },
            reads: 0, authority: &authority };
        let gate = IrqGate::new();
        assert_eq!(gate.pulse(&mut r, || authority.get()), Err(Error::Readback));
        assert_eq!(r.reads, 5);
        assert_eq!(r.inner.writes, [(0x60, 1), (0x64, 1)]);
        assert_eq!(gate.software_outcome(), None);
        assert!(gate.revoked_software_quiescent());
        assert_eq!(gate.pulse(&mut r, || true), Err(Error::Busy));
    }
    #[test]fn irq_probe_rejects_authority_loss_at_every_checkpoint(){
        for fail_at in 1..=14{
            let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
            let mut p=IrqProbe::new();
            let mut checks=0;
            assert!(p.pulse(&mut r,||{checks+=1;checks!=fail_at}).is_err());
            assert_eq!(checks,fail_at);
            let expected=&[(0x60,1),(0x64,1)][..match fail_at{1|2|3|4|5=>0,6|7|8|9=>1,_=>2}];
            assert_eq!(r.writes.as_slice(),expected);
            assert_eq!(p.pulse(&mut r,||panic!("consumed probe consulted authority")),Err(Error::Busy));
            assert_eq!(r.writes.as_slice(),expected);
        }
    }
    #[test]fn irq_probe_consumed_never_touches_registers_even_with_new_authority(){
        struct Forbidden;
        impl IrqRegisters for Forbidden{
            fn read_irq(&mut self,_:usize)->u32{panic!("consumed probe read MMIO")}
            fn write_irq(&mut self,_:usize,_:u32){panic!("consumed probe wrote MMIO")}
        }
        for allowed in [false,true]{
            let mut r=IrqFake{status:0,writes:Vec::new(),stuck:false};
            let mut p=IrqProbe::new();
            assert_eq!(p.pulse(&mut r,||allowed),if allowed{Ok(())}else{Err(Error::Busy)});
            assert_eq!(p.pulse(&mut Forbidden,||panic!("consumed probe checked authority")),Err(Error::Busy));
        }
    }
    #[test]fn irq_probe_rejects_all_unexpected_status_bits_after_raise(){
        struct Unexpected{status:u32,writes:Vec<(usize,u32)>,extra:u32}
        impl IrqRegisters for Unexpected{
            fn read_irq(&mut self,o:usize)->u32{match o{0=>0x010000ed,0x24=>self.status,_=>panic!()}}
            fn write_irq(&mut self,o:usize,v:u32){
                self.writes.push((o,v));
                assert_eq!(o,0x60);
                self.status=v|self.extra;
            }
        }
        for bit in 1..32{
            let mut r=Unexpected{status:0,writes:Vec::new(),extra:1u32<<bit};
            let mut p=IrqProbe::new();
            assert_eq!(p.pulse(&mut r,||true),Err(Error::Readback));
            assert_eq!(r.writes,[(0x60,1)]);
            assert_eq!(p.pulse(&mut r,||panic!("consumed probe")),Err(Error::Busy));
        }
    }
    fn pair()->CanaryPair{CanaryPair::new(0x110000,0x120000).unwrap()}
    #[test]
    fn dma_staging_detects_competing_command_without_launch() {
        struct Race { inner: Fake, command_reads: usize }
        impl Registers for Race {
            fn read32(&mut self, o: usize) -> u32 { self.inner.read32(o) }
            fn read64(&mut self, o: usize) -> u64 {
                if o == CMD {
                    self.command_reads += 1;
                    // The second idle check precedes staging; inject the race after staging.
                    if self.command_reads == 3 { return RUN; }
                }
                self.inner.read64(o)
            }
            fn write64(&mut self, o: usize, v: u64) {
                assert_ne!(o, CMD, "competing DMA must not be launched");
                self.inner.write64(o, v);
            }
        }
        let mut r = Race { inner: Fake::new(), command_reads: 0 };
        assert_eq!(transfer(&mut r, pair(), Direction::LoadSource, 3), Err(Error::Busy));
        assert_eq!(r.inner.writes.len(), 3);
    }
    #[test]fn fixed_canaries_and_transfer_order(){
        let mut f=Fake::new();
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Ok(()));
        assert_eq!(f.writes,vec![(SRC,0x110000),(DST,BUFFER),(COUNT,64),(CMD,1)]);
        f.writes.clear();
        assert_eq!(transfer(&mut f,pair(),Direction::StoreDestination,3),Ok(()));
        assert_eq!(f.writes,vec![(SRC,BUFFER),(DST,0x120000),(COUNT,64),(CMD,3)]);
    }
    #[test]fn invalid_addresses_or_identity_do_not_issue_dma(){
        for (s,d) in [(0,0x120000),(0x110001,0x120000),(0x110000,0x110000),(0x110000,0x200000)]{
            assert_eq!(CanaryPair::new(s,d),Err(Error::Address));
        }
        let mut f=Fake::new();f.id=0;
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Err(Error::Identity));
        assert!(f.writes.is_empty());
        let mut f=Fake::new();f.values[3]=RUN;
        assert_eq!(transfer(&mut f,pair(),Direction::LoadSource,3),Err(Error::Busy));
        assert!(f.writes.is_empty());
    }
    #[test]fn split_commands_on_two_devices_and_bounded_completion(){
        let mut a=Fake::new();let mut b=Fake::new();
        a.mode=1;b.mode=1;
        let x=start_selective(&mut a,Direction::LoadSource).unwrap();
        let y=start_selective(&mut b,Direction::StoreDestination).unwrap();
        assert!(x.running(&mut a));assert!(y.running(&mut b));
        assert!(matches!(start_selective(&mut a,Direction::LoadSource),Err(Error::Busy)));
        assert_eq!(x.finish(&mut a,2),Err(Error::Timeout));
        b.mode=0;assert_eq!(y.finish(&mut b,2),Ok(()));
    }
    #[test]fn split_completion_checks_register_identity_and_metadata(){
        let mut f=Fake::new();
        let p=start_selective(&mut f,Direction::LoadSource).unwrap();
        f.values[0]^=4096;
        assert_eq!(p.finish(&mut f,3),Err(Error::Readback));
        // Use a separate fixture after the failed completion; no retry on the same endpoint.
        let mut f=Fake::new();
        let p=start_selective(&mut f,Direction::StoreDestination).unwrap();
        f.id=0;assert!(!p.running(&mut f));
        assert_eq!(p.finish(&mut f,3),Err(Error::Readback));
    }
    #[test]
    fn pending_rejects_command_drift_during_active_readback() {
        struct Drift { inner: Fake }
        impl Registers for Drift {
            fn read32(&mut self, offset: usize) -> u32 {
                self.inner.read32(offset)
            }
            fn read64(&mut self, offset: usize) -> u64 {
                if offset == COUNT {
                    self.inner.values[(CMD-SRC)/8] = RUN | TO_RAM;
                }
                self.inner.read64(offset)
            }
            fn write64(&mut self, offset: usize, value: u64) {
                self.inner.write64(offset, value);
            }
        }
        let mut f=Fake::new();
        f.mode=1;
        let p=start_selective(&mut f,Direction::LoadSource).unwrap();
        let writes=f.writes.len();
        let mut r=Drift{inner:f};
        assert_eq!(p.finish(&mut r,1),Err(Error::Readback));
        assert_eq!(r.inner.writes.len(),writes);
    }
    #[test]
    fn pending_accepts_completion_on_last_poll() {
        struct Complete { inner: Fake, restart: bool, counts: u32 }
        impl Registers for Complete {
            fn read32(&mut self, offset: usize) -> u32 { self.inner.read32(offset) }
            fn read64(&mut self, offset: usize) -> u64 {
                if offset == COUNT {
                    self.counts += 1;
                    if self.counts == 1 {
                        self.inner.values[(CMD-SRC)/8] = 0;
                    } else if self.restart {
                        self.inner.values[(CMD-SRC)/8] = RUN;
                    }
                }
                self.inner.read64(offset)
            }
            fn write64(&mut self, offset: usize, value: u64) {
                self.inner.write64(offset, value);
            }
        }
        for restart in [false, true] {
            let mut f = Fake::new();
            f.mode = 1;
            let p = start_selective(&mut f, Direction::LoadSource).unwrap();
            let writes = f.writes.len();
            let mut r = Complete { inner: f, restart, counts: 0 };
            assert_eq!(p.finish(&mut r, 1), if restart { Err(Error::Readback) } else { Ok(()) });
            assert_eq!(r.inner.writes.len(), writes);
        }
    }
    #[test]
    fn pending_rejects_descriptor_drift_while_run_is_active() {
        let mut f=Fake::new();
        f.mode=1;
        let p=start_selective(&mut f,Direction::LoadSource).unwrap();
        f.values[0]^=4096;
        let writes=f.writes.len();
        assert_eq!(p.finish(&mut f,3),Err(Error::Readback));
        assert_eq!(f.writes.len(),writes);
    }
    #[test]fn timeout_or_ignored_command_never_counts_as_completion(){
        for (mode,err) in [(1,Error::Timeout),(2,Error::Readback),(3,Error::Readback)]{
            let mut f=Fake::new();f.mode=mode;
            assert_eq!(transfer(&mut f,pair(),Direction::StoreDestination,3),Err(err));
            assert_eq!(f.writes.iter().filter(|(o,_)|*o==CMD).count(),if mode==2{0}else{1});
        }
    }
}
