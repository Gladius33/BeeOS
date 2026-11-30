//! G05 protocol model, not a hardware reference monitor.
//! All platform observations below are trusted MODEL INPUTS. No service-facing
//! API, signature verification, page-table programming or IOMMU is provided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity { frame: u64, generation: u64, epoch: u64 }
type Digest = [u8; 32];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reference { id: Identity, digest: Digest }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Measurement { id: Identity, digest: Digest }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Decision { id: Identity, digest: Digest, permit: bool }
#[derive(Clone, Copy)]
struct Freeze { cpu_writes_blocked: bool, dma_writes_blocked: bool, no_exec_alias: bool }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase { Unadmitted, Executable, Revoking, Scrubbing, Retired, Quarantined }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lease { id: Identity, cpu: u8, seq: u64 }

// Serialized by the hypothetical monitor. The immutable reference is a value
// owned by M in this model; real authenticated A and physical enforcement are open.
struct Monitor {
    reference: Reference,
    phase: Phase,
    cpu_mask: u8,
    dma_mask: u8,
    cpu_acks: u8,
    dma_acks: u8,
    current: Option<Lease>,
    seq: u64,
}
impl Monitor {
    fn new(reference: Reference, cpu_mask: u8, dma_mask: u8) -> Option<Self> {
        if reference.id.frame == 0 || reference.id.frame & 4095 != 0 ||
            reference.id.generation == 0 || reference.id.epoch == 0 ||
            cpu_mask == 0 || cpu_mask & !15 != 0 { return None; }
        Some(Self { reference, phase: Phase::Unadmitted, cpu_mask, dma_mask,
            cpu_acks: 0, dma_acks: 0, current: None, seq: 0 })
    }
    // A, B and C never directly set execution rights. M checks its own
    // observation against A as well as the supplied B and C messages.
    fn admit(&mut self, b: Measurement, c: Decision, m: Measurement, f: Freeze) -> bool {
        let a = self.reference;
        if self.phase != Phase::Unadmitted || !f.cpu_writes_blocked ||
            !f.dma_writes_blocked || !f.no_exec_alias || !c.permit ||
            b.id != a.id || c.id != a.id || m.id != a.id ||
            b.digest != a.digest || c.digest != a.digest || m.digest != a.digest {
            return false;
        }
        self.phase = Phase::Executable;
        true
    }
    fn claim(&mut self, cpu: u8) -> Option<Lease> {
        if self.phase != Phase::Executable || cpu >= 4 ||
            self.cpu_mask & (1 << cpu) == 0 || self.current.is_some() { return None; }
        self.seq = self.seq.checked_add(1)?;
        let lease = Lease { id: self.reference.id, cpu, seq: self.seq };
        self.current = Some(lease);
        Some(lease)
    }
    // Trusted context-save/quiesce event, not an actual interrupt handler.
    fn stop(&mut self, lease: Lease) -> bool {
        if !matches!(self.phase, Phase::Executable | Phase::Revoking) ||
            self.current != Some(lease) { return false; }
        self.current = None;
        true
    }
    fn revoke(&mut self, id: Identity) -> bool {
        if self.phase != Phase::Executable || id != self.reference.id { return false; }
        self.phase = Phase::Revoking; // no more dispatch
        true
    }
    // CPU acknowledgements represent both quiescence and completed TLB
    // invalidation, DMA acknowledgements represent device stop and IOTLB completion.
    // The mask is monitor-owned; a claimant may not select a smaller set.
    fn ack_cpu(&mut self, id: Identity, cpu: u8) -> bool {
        if self.phase != Phase::Revoking || id != self.reference.id || cpu >= 4 ||
            self.current.is_some_and(|l| l.cpu == cpu) { return false; }
        let bit = 1 << cpu;
        if self.cpu_mask & bit == 0 || self.cpu_acks & bit != 0 { return false; }
        self.cpu_acks |= bit;
        true
    }
    fn ack_dma(&mut self, id: Identity, device: u8) -> bool {
        if self.phase != Phase::Revoking || id != self.reference.id || device >= 8 { return false; }
        let bit = 1 << device;
        if self.dma_mask & bit == 0 || self.dma_acks & bit != 0 { return false; }
        self.dma_acks |= bit;
        true
    }
    fn timeout(&mut self) -> bool {
        if !matches!(self.phase, Phase::Revoking | Phase::Scrubbing) { return false; }
        self.phase = Phase::Quarantined;
        true
    }
    fn begin_scrub(&mut self) -> bool {
        if self.phase != Phase::Revoking || self.current.is_some() ||
            self.cpu_acks != self.cpu_mask || self.dma_acks != self.dma_mask { return false; }
        self.phase = Phase::Scrubbing;
        true
    }
    fn finish_scrub(&mut self, verified_zero: bool) -> bool {
        if self.phase != Phase::Scrubbing { return false; }
        self.phase = if verified_zero { Phase::Retired } else { Phase::Quarantined };
        verified_zero
    }
    // Only the retired physical frame can become eligible for reprovisioning.
    // A fresh authenticated reference is still required; no rights are carried over.
    fn next_identity(&self) -> Option<Identity> {
        if self.phase != Phase::Retired { return None; }
        let id = self.reference.id;
        Some(Identity { generation: id.generation.checked_add(1)?, ..id })
    }
}
const ID: Identity = Identity { frame: 0x300000, generation: 1, epoch: 1 };
const REF: Reference = Reference { id: ID, digest: [0x42; 32] };
const MEASURE: Measurement = Measurement { id: ID, digest: REF.digest };
const PERMIT: Decision = Decision { id: ID, digest: REF.digest, permit: true };
const FROZEN: Freeze = Freeze { cpu_writes_blocked: true, dma_writes_blocked: true, no_exec_alias: true };

pub(crate) fn witness() -> bool {
    let Some(mut m) = Monitor::new(REF, 3, 1) else { return false; };
    let bad = Measurement { digest: [0; 32], ..MEASURE };
    if m.admit(MEASURE, PERMIT, bad, FROZEN) || !m.admit(MEASURE, PERMIT, MEASURE, FROZEN) { return false; }
    let Some(a) = m.claim(0) else { return false; };
    if m.claim(1).is_some() || !m.stop(a) { return false; }
    let Some(b) = m.claim(1) else { return false; };
    if m.stop(a) || !m.revoke(ID) || m.claim(0).is_some() ||
        m.ack_cpu(ID, 1) || !m.ack_cpu(ID, 0) || m.begin_scrub() ||
        !m.stop(b) || !m.ack_cpu(ID, 1) || m.begin_scrub() ||
        !m.ack_dma(ID, 0) || !m.begin_scrub() || !m.finish_scrub(true) { return false; }
    m.next_identity() == Some(Identity { generation: 2, ..ID }) &&
        !m.admit(MEASURE, PERMIT, MEASURE, FROZEN) && m.claim(0).is_none()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn active() -> Monitor {
        let mut m = Monitor::new(REF, 3, 1).unwrap();
        assert!(m.admit(MEASURE, PERMIT, MEASURE, FROZEN));
        m
    }
    #[test] fn guest_model_sequence() { assert!(witness()); }
    #[test] fn compromised_messages_and_freeze() {
        let mut m = Monitor::new(REF, 3, 1).unwrap();
        let stale = Identity { generation: 2, ..ID };
        let other = Identity { frame: 0x400000, ..ID };
        let epoch = Identity { epoch: 2, ..ID };
        for id in [stale, other, epoch] {
            assert!(!m.admit(Measurement { id, ..MEASURE }, PERMIT, MEASURE, FROZEN));
            assert!(!m.admit(MEASURE, Decision { id, ..PERMIT }, MEASURE, FROZEN));
            assert!(!m.admit(MEASURE, PERMIT, Measurement { id, ..MEASURE }, FROZEN));
        }
        assert!(!m.admit(Measurement { digest: [1;32], ..MEASURE }, PERMIT, MEASURE, FROZEN));
        assert!(!m.admit(MEASURE, Decision { digest: [1;32], ..PERMIT }, MEASURE, FROZEN));
        assert!(!m.admit(MEASURE, Decision { permit: false, ..PERMIT }, MEASURE, FROZEN));
        for f in [Freeze { cpu_writes_blocked: false, ..FROZEN },
                  Freeze { dma_writes_blocked: false, ..FROZEN },
                  Freeze { no_exec_alias: false, ..FROZEN }] {
            assert!(!m.admit(MEASURE, PERMIT, MEASURE, f));
        }
        assert!(m.claim(0).is_none());
        assert!(m.admit(MEASURE, PERMIT, MEASURE, FROZEN));
    }
    #[test] fn timeout_never_recycles() {
        let mut m = active();
        let l = m.claim(0).unwrap();
        assert!(m.revoke(ID));
        assert!(!m.ack_cpu(ID, 0));
        assert!(m.timeout());
        assert!(!m.stop(l));
        assert!(!m.ack_cpu(ID, 0));
        assert!(!m.ack_dma(ID, 0));
        assert!(!m.begin_scrub());
        assert!(!m.finish_scrub(true));
        assert_eq!(m.next_identity(), None);
    }
    #[test] fn every_ack_subset_and_order() {
        for mask in 0..8u8 {
            for order in [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]] {
                let mut m = active();
                assert!(m.revoke(ID));
                assert!(!m.revoke(ID));
                for k in order {
                    if mask & (1 << k) == 0 { continue; }
                    if k == 2 { assert!(m.ack_dma(ID,0)); assert!(!m.ack_dma(ID,0)); }
                    else { assert!(m.ack_cpu(ID,k)); assert!(!m.ack_cpu(ID,k)); }
                }
                assert!(!m.ack_cpu(Identity { epoch: 2, ..ID },0));
                assert!(!m.ack_dma(ID,1));
                assert_eq!(m.begin_scrub(), mask == 7);
                if mask == 7 { assert!(m.finish_scrub(true)); assert!(m.next_identity().is_some()); }
                else { assert!(m.timeout()); assert_eq!(m.next_identity(),None); }
            }
        }
    }
    #[test] fn scrub_failure_and_generation_exhaustion() {
        for clean in [false,true] {
            let id = Identity { generation: u64::MAX, ..ID };
            let mut m = Monitor::new(Reference { id, ..REF },1,0).unwrap();
            assert!(m.admit(Measurement { id, ..MEASURE }, Decision { id, ..PERMIT },
                Measurement { id, ..MEASURE }, FROZEN));
            assert!(m.revoke(id)); assert!(m.ack_cpu(id,0));
            assert!(m.begin_scrub()); assert_eq!(m.finish_scrub(clean),clean);
            assert_eq!(m.next_identity(),None);
        }
    }
    #[test] fn invalid_masks_and_exclusive_lease() {
        assert!(Monitor::new(REF,0,0).is_none());
        assert!(Monitor::new(REF,16,0).is_none());
        let mut m = active();
        assert!(m.claim(2).is_none()); assert!(m.claim(255).is_none());
        let a = m.claim(0).unwrap(); assert!(m.claim(1).is_none());
        assert!(m.stop(a)); let b = m.claim(1).unwrap();
        assert_ne!(a,b); assert!(!m.stop(a)); assert!(m.stop(b));
    }
}
