//! Atomic bounded data-frame ownership for trusted kernel CPU workers.
//! No persistent user mappings or DMA. Temporary mappings must be gone before
//! the callback returns; failure permanently retires the frame.
use super::memory::{MemoryMap,ARENA_START,FRAMES,PAGE};
use core::sync::atomic::{AtomicU64,AtomicUsize,Ordering};
const FREE:u64=1;
const BUSY:u64=2;
const LIVE:u64=3;
const RETIRED:u64=4;
fn word(g:u32,owner:u8,state:u64)->u64 { (u64::from(g)<<32)|(u64::from(owner)<<8)|state }
fn addr(i:usize)->u64 {ARENA_START+i as u64*PAGE}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Handle { index:usize,generation:u32 }
pub(crate) struct Frames { slots:[AtomicU64;FRAMES],initial:AtomicUsize }
impl Frames {
    pub(crate) const fn new()->Self {
        Self{slots:[const{AtomicU64::new(0)};FRAMES],initial:AtomicUsize::new(0)}
    }
    // Called exactly once by the BSP, before any worker is started.
    pub(crate) fn prepare(&self,map:&MemoryMap<'_>)->bool {
        if self.initial.compare_exchange(0,usize::MAX,Ordering::AcqRel,Ordering::Relaxed).is_err(){return false;}
        let mut n=0;
        for (i,s) in self.slots.iter().enumerate(){
            if map.usable(addr(i)){s.store(word(1,0,FREE),Ordering::Relaxed);n+=1;}
        }
        self.initial.store(n,Ordering::Release);
        n>=8
    }
    fn ready(&self)->bool { let n=self.initial.load(Ordering::Acquire); n>=8 && n<=FRAMES }
    pub(crate) fn allocate(&self,owner:u8,mut scrub:impl FnMut(u64)->bool)->Option<Handle>{
        if owner==0 || !self.ready(){return None;}
        for (i,s) in self.slots.iter().enumerate(){
            let old=s.load(Ordering::Acquire);
            if old&0xffffffff!=FREE{continue;}
            let g=(old>>32) as u32;
            if s.compare_exchange(old,word(g,owner,BUSY),Ordering::AcqRel,Ordering::Relaxed).is_err(){continue;}
            if !scrub(addr(i)){s.store(word(g,0,RETIRED),Ordering::Release);return None;}
            s.store(word(g,owner,LIVE),Ordering::Release);
            return Some(Handle{index:i,generation:g});
        }
        None
    }
    // Lock the frame for the whole callback, so concurrent release or access
    // using the same handle cannot overlap even if the caller misuses it.
    fn lock(&self,owner:u8,h:Handle)->Option<&AtomicU64>{
        if owner==0 || !self.ready(){return None;}
        let s=self.slots.get(h.index)?;
        s.compare_exchange(word(h.generation,owner,LIVE),word(h.generation,owner,BUSY),
            Ordering::AcqRel,Ordering::Relaxed).ok()?;
        Some(s)
    }
    pub(crate) fn access(&self,owner:u8,h:Handle,op:impl FnOnce(u64)->bool)->bool{
        let Some(s)=self.lock(owner,h) else{return false;};
        let ok=op(addr(h.index));
        s.store(if ok{word(h.generation,owner,LIVE)}else{word(h.generation,0,RETIRED)},Ordering::Release);
        ok
    }
    pub(crate) fn release(&self,owner:u8,h:Handle,scrub:impl FnOnce(u64)->bool)->bool{
        let Some(s)=self.lock(owner,h) else{return false;};
        let clean=scrub(addr(h.index));
        let next=h.generation.checked_add(1).filter(|_|clean);
        s.store(match next{Some(g)=>word(g,0,FREE),None=>word(h.generation,0,RETIRED)},Ordering::Release);
        clean
    }
    pub(crate) fn verify_free(&self)->bool{
        if !self.ready(){return false;}
        let mut n=0;
        for s in &self.slots{
            let v=s.load(Ordering::Acquire);
            if v==0{continue;}
            if v&0xffffffff!=FREE || v>>32==0{return false;}
            n+=1;
        }
        n==self.initial.load(Ordering::Acquire)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn map()->[u8;24]{
        let mut b=[0;24];b[..4].copy_from_slice(&20u32.to_le_bytes());
        b[4..12].copy_from_slice(&ARENA_START.to_le_bytes());
        b[12..20].copy_from_slice(&(PAGE*FRAMES as u64).to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());b
    }
    #[test] fn owner_stale_and_nested_access(){
        let p=Frames::new();assert!(p.prepare(&MemoryMap::parse(&map()).unwrap()));
        let a=p.allocate(1,|_|true).unwrap();
        assert!(!p.access(2,a,|_|panic!()));
        assert!(p.access(1,a,|_|{assert!(!p.release(1,a,|_|panic!()));assert!(!p.access(1,a,|_|panic!()));true}));
        assert!(p.release(1,a,|_|true));let b=p.allocate(2,|_|true).unwrap();
        assert_eq!(a.index,b.index);assert_ne!(a,b);
        assert!(!p.access(1,a,|_|panic!()));assert!(p.release(2,b,|_|true));assert!(p.verify_free());
    }
    #[test] fn failed_scrub_and_access_retire(){
        let p=Frames::new();assert!(p.prepare(&MemoryMap::parse(&map()).unwrap()));
        assert!(p.allocate(1,|_|false).is_none());
        let a=p.allocate(1,|_|true).unwrap();assert_eq!(a.index,1);
        assert!(!p.access(1,a,|_|false));assert!(!p.release(1,a,|_|panic!()));
        let b=p.allocate(1,|_|true).unwrap();assert_eq!(b.index,2);
        assert!(!p.release(1,b,|_|false));assert!(!p.verify_free());
    }
    #[test] fn exhaustion_and_generation_wrap(){
        let p=Frames::new();assert!(p.prepare(&MemoryMap::parse(&map()).unwrap()));
        p.slots[0].store(word(u32::MAX,0,FREE),Ordering::Relaxed);
        let a=p.allocate(1,|_|true).unwrap();assert!(p.release(1,a,|_|true));
        let mut hs=Vec::new();for _ in 1..FRAMES{hs.push(p.allocate(1,|_|true).unwrap());}
        assert!(p.allocate(1,|_|panic!()).is_none());
        for h in hs{assert!(p.release(1,h,|_|true));}
        assert!(!p.verify_free());
    }
    #[test] fn four_workers_no_duplicate_or_dirty_frame(){
        let p=Frames::new();assert!(p.prepare(&MemoryMap::parse(&map()).unwrap()));
        let values=[const{AtomicU64::new(0)};FRAMES];
        std::thread::scope(|s|{
            let mut hs=Vec::new();
            for owner in 1..=4u8{let p=&p;let v=&values;
                hs.push(s.spawn(move||{
                    for round in 1..=128u64{
                        let h=p.allocate(owner,|a|v[((a-ARENA_START)/PAGE) as usize].load(Ordering::Acquire)==0).unwrap();
                        let token=(u64::from(owner)<<32)|round;
                        assert!(p.access(owner,h,|a|v[((a-ARENA_START)/PAGE) as usize].compare_exchange(0,token,Ordering::AcqRel,Ordering::Relaxed).is_ok()));
                        assert!(p.access(owner,h,|a|v[((a-ARENA_START)/PAGE) as usize].load(Ordering::Acquire)==token));
                        assert!(p.release(owner,h,|a|v[((a-ARENA_START)/PAGE) as usize].swap(0,Ordering::AcqRel)==token));
                    }
                }));
            }
            for h in hs{h.join().unwrap();}
        });
        assert!(p.verify_free());assert!(values.iter().all(|v|v.load(Ordering::Relaxed)==0));
    }
}
