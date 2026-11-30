//! Bounded boot-time physical frame ownership. No heap, no user ABI.
//! The caller owns the sole pool and provides a trusted exclusive scrub backend.
use super::Rights;

pub(crate) const PAGE: u64 = 4096;
pub(crate) const ARENA_START: u64 = 0x20_0000;
pub(crate) const FRAMES: usize = 512;
pub(crate) const ARENA_END: u64 = ARENA_START + PAGE * FRAMES as u64;
pub(crate) const MAX_MAP: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MapError { Length, Entry, Overflow }

fn u32_at(s: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(s.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(s: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(s.get(at..at.checked_add(8)?)?.try_into().ok()?))
}
#[derive(Clone, Copy)]
struct Region { start: u64, end: u64, kind: u32 }
fn entry(bytes: &[u8], pos: usize) -> Result<(Region, usize), MapError> {
    let len = u32_at(bytes, pos).ok_or(MapError::Entry)? as usize;
    if len < 20 { return Err(MapError::Entry); }
    let body = pos.checked_add(4).ok_or(MapError::Overflow)?;
    let next = body.checked_add(len).ok_or(MapError::Overflow)?;
    let s = bytes.get(body..next).ok_or(MapError::Entry)?;
    let start = u64_at(s, 0).ok_or(MapError::Entry)?;
    let size = u64_at(s, 8).ok_or(MapError::Entry)?;
    let end = start.checked_add(size).ok_or(MapError::Overflow)?;
    let kind = u32_at(s, 16).ok_or(MapError::Entry)?;
    Ok((Region { start, end, kind }, next))
}

pub(crate) struct MemoryMap<'a>(&'a [u8]);
impl<'a> MemoryMap<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, MapError> {
        if bytes.is_empty() || bytes.len() > MAX_MAP { return Err(MapError::Length); }
        let mut pos = 0;
        while pos < bytes.len() { pos = entry(bytes, pos)?.1; }
        Ok(Self(bytes))
    }
    // MMIO must not overlap any firmware-advertised usable RAM, even if a
    // conflicting reserved descriptor exists. Reject ambiguity rather than
    // applying the allocator's reserved-overrides-usable rule.
    pub(crate) fn excludes_usable(&self, addr:u64, len:u64)->bool {
        let Some(end)=addr.checked_add(len) else {return false;};
        if len==0 {return false;}
        let mut pos=0;
        while pos<self.0.len() {
            let Ok((r,next))=entry(self.0,pos) else {return false;};
            pos=next;
            if r.kind==1 && r.start<r.end && r.start<end && addr<r.end {return false;}
        }
        true
    }
    // Require one usable descriptor to cover the full page. All non-usable
    // descriptors (including unknown types) take precedence, regardless of order.
    pub(crate) fn usable(&self, addr: u64) -> bool {
        if addr % PAGE != 0 { return false; }
        let Some(end) = addr.checked_add(PAGE) else { return false; };
        let mut pos = 0;
        let mut covered = false;
        while pos < self.0.len() {
            let Ok((r, next)) = entry(self.0, pos) else { return false; };
            pos = next;
            if r.start == r.end { continue; }
            if r.kind != 1 && r.start < end && addr < r.end { return false; }
            if r.kind == 1 && r.start <= addr && end <= r.end { covered = true; }
        }
        covered
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameHandle { slot: u16, generation: u32 }
#[derive(Clone, Copy, PartialEq, Eq)]
enum State { Reserved, Free, Quarantined, Live, Retired }
#[derive(Clone, Copy)]
struct Slot { state: State, generation: u32, owner: u32, rights: Option<Rights> }
const EMPTY: Slot = Slot { state: State::Reserved, generation: 1, owner: 0, rights: None };

pub(crate) struct FramePool { slots: [Slot; FRAMES] }
impl FramePool {
    pub(crate) fn new(map: &MemoryMap<'_>) -> Self {
        let mut pool = Self { slots: [EMPTY; FRAMES] };
        for (i, slot) in pool.slots.iter_mut().enumerate() {
            if map.usable(Self::addr(i)) { slot.state = State::Free; }
        }
        pool
    }
    fn addr(i: usize) -> u64 { ARENA_START + i as u64 * PAGE }
    pub(crate) fn free_count(&self) -> usize {
        self.slots.iter().filter(|s| s.state == State::Free).count()
    }
    // G03 data objects only. Executable frame admission is deliberately absent.
    // Scrub must return true only after successful exclusive zero + unmap.
    pub(crate) fn allocate(&mut self, owner: u32, rights: Rights,
                           mut scrub: impl FnMut(u64) -> bool) -> Option<FrameHandle> {
        if owner == 0 || rights.contains(Rights::EXECUTE) { return None; }
        let i = self.slots.iter().position(|s| s.state == State::Free)?;
        let slot = &mut self.slots[i];
        slot.state = State::Quarantined;
        if !scrub(Self::addr(i)) {
            slot.state = State::Retired;
            return None;
        }
        slot.owner = owner;
        slot.rights = Some(rights);
        slot.state = State::Live;
        Some(FrameHandle { slot: i as u16, generation: slot.generation })
    }
    pub(crate) fn resolve(&self, owner: u32, handle: FrameHandle, need: Rights) -> Option<u64> {
        let i = usize::from(handle.slot);
        let s = self.slots.get(i)?;
        if s.state != State::Live || s.owner != owner || s.generation != handle.generation
            || !s.rights?.contains(need) { return None; }
        Some(Self::addr(i))
    }
    // Only the trusted kernel may call this, after proving no CPU/DMA mappings
    // survive. G03's single-BSP scratch window has synchronous lifetime.
    pub(crate) fn release(&mut self, owner: u32, handle: FrameHandle,
                          mut scrub: impl FnMut(u64) -> bool) -> bool {
        let i = usize::from(handle.slot);
        let Some(s) = self.slots.get_mut(i) else { return false; };
        if s.state != State::Live || s.owner != owner || s.generation != handle.generation {
            return false;
        }
        s.state = State::Quarantined;
        s.owner = 0;
        s.rights = None;
        let clean = scrub(Self::addr(i));
        if let Some(next) = s.generation.checked_add(1).filter(|_| clean) {
            s.generation = next;
            s.state = State::Free;
        } else { s.state = State::Retired; }
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn push(v: &mut Vec<u8>, start: u64, size: u64, kind: u32) {
        v.extend(20u32.to_le_bytes()); v.extend(start.to_le_bytes());
        v.extend(size.to_le_bytes()); v.extend(kind.to_le_bytes());
    }
    fn full() -> Vec<u8> {
        let mut v = Vec::new(); push(&mut v, 0, 0x800000, 1); v
    }
    #[test] fn mmio_ram_overlap_denied() {
        let mut v=full(); push(&mut v,0x200000,4096,2);
        let m=MemoryMap::parse(&v).unwrap();
        assert!(!m.excludes_usable(0x200000,4096));
        assert!(!m.excludes_usable(0x7ff000,8192));
        assert!(m.excludes_usable(0xfed90000,4096));
        assert!(!m.excludes_usable(u64::MAX,2));
        assert!(!m.excludes_usable(0,0));
    }
    #[test] fn malformed_maps_fail_closed() {
        assert!(MemoryMap::parse(&[]).is_err());
        let v = full();
        for n in 1..v.len() { assert!(MemoryMap::parse(&v[..n]).is_err()); }
        for size in [0u32, 19, u32::MAX] {
            let mut bad = v.clone(); bad[..4].copy_from_slice(&size.to_le_bytes());
            assert!(MemoryMap::parse(&bad).is_err());
        }
        let mut bad = Vec::new(); push(&mut bad, u64::MAX-3, 5, 1);
        assert!(matches!(MemoryMap::parse(&bad), Err(MapError::Overflow)));
        let mut bad = v.clone(); bad.push(0);
        assert!(MemoryMap::parse(&bad).is_err());
        assert!(MemoryMap::parse(&vec![0; MAX_MAP+1]).is_err());
    }
    #[test] fn extended_entries_and_zero_length() {
        let mut v = full(); v[..4].copy_from_slice(&24u32.to_le_bytes());
        v.extend([0;4]); push(&mut v, ARENA_START, 0, 2);
        assert!(MemoryMap::parse(&v).unwrap().usable(ARENA_START));
    }
    #[test] fn reserved_overlap_wins_both_orders() {
        for reverse in [false,true] {
            let mut v = Vec::new();
            if reverse { push(&mut v, ARENA_START+1, 1, 99); }
            push(&mut v, 0, 0x800000, 1);
            if !reverse { push(&mut v, ARENA_START+1, 1, 99); }
            let m = MemoryMap::parse(&v).unwrap();
            assert!(!m.usable(ARENA_START)); assert!(m.usable(ARENA_START+PAGE));
            let mut p = FramePool::new(&m);
            assert_eq!(p.free_count(), FRAMES-1);
            let h = p.allocate(1, Rights::READ, |_| true).unwrap();
            assert_eq!(p.resolve(1,h,Rights::READ), Some(ARENA_START+PAGE));
        }
    }
    #[test] fn partial_pages_and_unaligned_addresses_denied() {
        let mut v = Vec::new(); push(&mut v, ARENA_START+1, PAGE*2-2, 1);
        let m = MemoryMap::parse(&v).unwrap();
        assert!(!m.usable(ARENA_START)); assert!(!m.usable(ARENA_START+PAGE));
        assert!(!m.usable(ARENA_START+1)); assert!(!m.usable(u64::MAX & !(PAGE-1)));
        assert_eq!(FramePool::new(&m).free_count(),0);
    }
    #[test] fn owner_rights_generation_and_scrub() {
        let v=full(); let mut p=FramePool::new(&MemoryMap::parse(&v).unwrap());
        assert!(p.allocate(0,Rights::READ, |_| panic!()).is_none());
        assert!(p.allocate(1,Rights::EXECUTE, |_| panic!()).is_none());
        let h=p.allocate(1,Rights::READ,|a| a==ARENA_START).unwrap();
        assert_eq!(p.resolve(1,h,Rights::READ),Some(ARENA_START));
        assert_eq!(p.resolve(2,h,Rights::READ),None);
        assert_eq!(p.resolve(1,h,Rights::WRITE),None);
        assert!(!p.release(2,h, |_| panic!()));
        assert!(p.release(1,h,|a| a==ARENA_START));
        let n=p.allocate(2,Rights::WRITE, |_| true).unwrap();
        assert_ne!(h,n); assert_eq!(p.resolve(1,h,Rights::READ),None);
        assert!(!p.release(1,h, |_| panic!()));
        assert_eq!(p.resolve(2,n,Rights::WRITE),Some(ARENA_START));
    }
    #[test] fn scrub_failure_and_generation_exhaustion_retire() {
        let v=full(); let mut p=FramePool::new(&MemoryMap::parse(&v).unwrap());
        assert!(p.allocate(1,Rights::READ, |_| false).is_none());
        assert_eq!(p.free_count(),FRAMES-1);
        p.slots[1].generation=u32::MAX;
        let h=p.allocate(1,Rights::READ, |_| true).unwrap();
        assert!(p.release(1,h, |_| true));
        let n=p.allocate(1,Rights::READ, |_| true).unwrap();
        assert_eq!(p.resolve(1,n,Rights::READ),Some(ARENA_START+2*PAGE));
        assert!(!p.release(1,n, |_| false));
        assert_eq!(p.resolve(1,n,Rights::READ),None);
        assert_eq!(p.free_count(),FRAMES-3);
    }
    #[test] fn all_frames_unique_and_exhaustion_safe() {
        let v=full(); let mut p=FramePool::new(&MemoryMap::parse(&v).unwrap());
        let mut handles=Vec::new();
        for i in 0..FRAMES {
            let h=p.allocate(7,Rights::READ, |_| true).unwrap();
            assert_eq!(p.resolve(7,h,Rights::READ),Some(ARENA_START+i as u64*PAGE));
            handles.push(h);
        }
        assert!(p.allocate(7,Rights::READ, |_| panic!()).is_none());
        for h in handles { assert!(p.release(7,h, |_| true)); }
        assert_eq!(p.free_count(),FRAMES);
    }
}
