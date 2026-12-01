//! One-shot CPU-only transaction. Trusted AP handlers, no DMA or persistent user execution.
use core::sync::atomic::{AtomicU64,Ordering};
const PENDING:u64=1;
const SCRUBBING:u64=2;
const RECYCLED:u64=3;
const QUARANTINED:u64=4;
const PHASE:u64=7;
fn encode(epoch:u32,required:u8,acked:u8,phase:u64)->u64 {
    (u64::from(epoch)<<32)|(u64::from(required)<<16)|(u64::from(acked)<<8)|phase
}
fn epoch(w:u64)->u32{(w>>32) as u32}
fn required(w:u64)->u8{(w>>16) as u8}
fn acked(w:u64)->u8{(w>>8) as u8}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Finish { Recycled, Quarantined, Denied }
pub(crate) struct Revocation(AtomicU64);
impl Revocation {
    pub(crate) const fn new()->Self{Self(AtomicU64::new(0))}
    pub(crate) fn begin(&self,e:u32,mask:u8)->bool{
        if e==0 || mask==0 || mask&!0x0e!=0{return false;}
        self.0.compare_exchange(0,encode(e,mask,0,PENDING),Ordering::Release,Ordering::Relaxed).is_ok()
    }
    pub(crate) fn ack(&self,e:u32,slot:u8)->bool{
        if slot==0 || slot>3{return false;}
        let bit=1<<slot;
        for _ in 0..8 {
            let w=self.0.load(Ordering::Acquire);
            if epoch(w)!=e || w&PHASE!=PENDING || required(w)&bit==0 || acked(w)&bit!=0{return false;}
            let n=encode(e,required(w),acked(w)|bit,PENDING);
            if self.0.compare_exchange(w,n,Ordering::AcqRel,Ordering::Relaxed).is_ok(){return true;}
        }
        false
    }
    pub(crate) fn finish(&self,e:u32,timed_out:bool,scrub:impl FnOnce()->bool)->Finish{
        for _ in 0..8 {
            let w=self.0.load(Ordering::Acquire);
            if epoch(w)!=e || w&PHASE!=PENDING{return Finish::Denied;}
            if required(w)!=acked(w) && !timed_out{return Finish::Denied;}
            let next=if timed_out{QUARANTINED}else{SCRUBBING};
            if self.0.compare_exchange(w,(w&!PHASE)|next,Ordering::AcqRel,Ordering::Relaxed).is_err(){continue;}
            if timed_out{return Finish::Quarantined;}
            let clean=scrub();
            self.0.store((w&!PHASE)|if clean{RECYCLED}else{QUARANTINED},Ordering::Release);
            return if clean{Finish::Recycled}else{Finish::Quarantined};
        }
        Finish::Denied
    }
    pub(crate) fn is_quarantined(&self,e:u32)->bool{
        let w=self.0.load(Ordering::Acquire);epoch(w)==e && w&PHASE==QUARANTINED
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn all_acks_before_scrub(){
        let r=Revocation::new();assert!(r.begin(1,0x0e));
        assert!(r.ack(1,1));assert_eq!(r.finish(1,false,||panic!()),Finish::Denied);
        assert!(r.ack(1,2));assert!(r.ack(1,3));
        assert_eq!(r.finish(1,false,||true),Finish::Recycled);
        assert_eq!(r.finish(1,false,||panic!()),Finish::Denied);assert!(!r.ack(1,3));
    }
    #[test] fn timeout_terminal_and_late_ack(){
        let r=Revocation::new();assert!(r.begin(9,0x0e));assert!(r.ack(9,1));
        assert_eq!(r.finish(9,true,||panic!()),Finish::Quarantined);
        assert!(r.is_quarantined(9));assert!(!r.ack(9,2));assert!(!r.ack(9,3));
        assert!(!r.begin(10,0x0e));assert_eq!(r.finish(9,false,||panic!()),Finish::Denied);
    }
    #[test] fn wrong_epoch_unexpected_and_duplicate_ack(){
        let r=Revocation::new();assert!(!r.begin(0,2));assert!(!r.begin(1,1));assert!(r.begin(3,2));
        for (e,s) in [(2,1),(3,0),(3,2),(3,4)]{assert!(!r.ack(e,s));}
        assert!(r.ack(3,1));assert!(!r.ack(3,1));
        assert_eq!(r.finish(3,false,||false),Finish::Quarantined);assert!(r.is_quarantined(3));
    }
    #[test] fn concurrent_ack_and_single_finisher(){
        let r=Revocation::new();assert!(r.begin(1,0x0e));
        std::thread::scope(|s|{for i in 1..=3{let r=&r;s.spawn(move||assert!(r.ack(1,i)));}});
        let calls=core::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s|{for _ in 0..4{let r=&r;let calls=&calls;
            s.spawn(move||{let _=r.finish(1,false,||{calls.fetch_add(1,Ordering::Relaxed);true});});}});
        assert_eq!(calls.load(Ordering::Relaxed),1);
    }
    #[test] fn timeout_racing_ack_never_scrubs(){
        for _ in 0..64{
            let r=Revocation::new();assert!(r.begin(1,2));
            std::thread::scope(|s|{s.spawn(||{let _=r.ack(1,1);});
                assert_eq!(r.finish(1,true,||panic!()),Finish::Quarantined);});
            assert!(r.is_quarantined(1));
        }
    }
}

/// Serialized monitor-side model, independent of CPU-only Revocation above.
/// No hardware observations are synthesized here. The monitor must obtain
/// completion/quiescence/invalidation and scrub evidence independently.
/// Tokens are NOT endpoint credentials: a PCI device can reuse an IOVA
/// without a software generation, so hardware reassign needs device drain.
#[allow(dead_code)]
pub(crate) mod dma {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub(crate) struct Grant { requester:u16, frame:u64, iova:u64, generation:u64 }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub(crate) struct Ticket { grant:Grant, sequence:u64 }
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    enum Phase { Free, Active, Revoking, Invalidated, Quarantined }
    pub(crate) struct Slot {
        requester:u16, frame:u64, iova:u64, generation:u64, sequence:u64,
        phase:Phase, pending:Option<Ticket>,
    }
    impl Slot {
        pub(crate) fn new(requester:u16,frame:u64,iova:u64)->Option<Self>{
            if frame==0 || iova==0 || frame&4095!=0 || iova&4095!=0{return None;}
            Some(Self{requester,frame,iova,generation:1,sequence:0,phase:Phase::Free,pending:None})
        }
        fn identity(&self)->Grant{
            Grant{requester:self.requester,frame:self.frame,iova:self.iova,generation:self.generation}
        }
        pub(crate) fn grant(&mut self)->Option<Grant>{
            if self.phase!=Phase::Free{return None;}
            self.phase=Phase::Active;Some(self.identity())
        }
        pub(crate) fn submit(&mut self,g:Grant)->Option<Ticket>{
            if self.phase!=Phase::Active || g!=self.identity() || self.pending.is_some(){return None;}
            let Some(sequence)=self.sequence.checked_add(1)else{self.phase=Phase::Quarantined;return None;};
            self.sequence=sequence;
            let t=Ticket{grant:g,sequence};self.pending=Some(t);Some(t)
        }
        pub(crate) fn complete(&mut self,t:Ticket)->bool{
            if !matches!(self.phase,Phase::Active|Phase::Revoking) || self.pending!=Some(t) ||
                t.grant!=self.identity(){return false;}
            self.pending=None;true
        }
        pub(crate) fn revoke(&mut self,g:Grant)->bool{
            if self.phase!=Phase::Active || g!=self.identity(){return false;}
            self.phase=Phase::Revoking;true
        }
        /// Trusted monitor evidence, never endpoint-provided boolean claims.
        pub(crate) fn acknowledge(&mut self,g:Grant,stopped:bool,context:bool,iotlb:bool)->bool{
            if self.phase!=Phase::Revoking || g!=self.identity() || self.pending.is_some(){return false;}
            if !(stopped && context && iotlb){return false;}
            self.phase=Phase::Invalidated;true
        }
        pub(crate) fn scrub(&mut self,g:Grant,verified_zero:bool)->bool{
            if self.phase!=Phase::Invalidated || g!=self.identity(){return false;}
            if !verified_zero{self.phase=Phase::Quarantined;return false;}
            let Some(next)=self.generation.checked_add(1)else{self.phase=Phase::Quarantined;return false;};
            self.generation=next;self.phase=Phase::Free;true
        }
        pub(crate) fn timeout(&mut self,g:Grant)->bool{
            if g!=self.identity() || !matches!(self.phase,Phase::Active|Phase::Revoking|Phase::Invalidated){
                return false;
            }
            self.phase=Phase::Quarantined;true
        }
    }
    #[cfg(test)]
    mod tests{
        use super::*;
        fn slot()->Slot{Slot::new(0x20,0x170000,0x400000).unwrap()}
        #[test]fn generation_and_sequence_replays_rejected(){
            let mut s=slot();let g=s.grant().unwrap();let t=s.submit(g).unwrap();
            assert!(s.complete(t));let u=s.submit(g).unwrap();assert_ne!(u,t);
            assert!(!s.complete(t));assert!(s.complete(u));assert!(s.revoke(g));
            assert!(s.acknowledge(g,true,true,true));assert!(s.scrub(g,true));
            let next=s.grant().unwrap();assert_ne!(g,next);assert!(s.submit(g).is_none());
            assert!(!s.revoke(g));assert!(!s.complete(u));assert!(!s.timeout(g));
            let t=s.submit(next).unwrap();assert!(s.complete(t));
        }
        #[test]fn stop_and_both_invalidations_and_completion_required(){
            let mut s=slot();let g=s.grant().unwrap();let t=s.submit(g).unwrap();
            assert!(s.revoke(g));assert!(s.submit(g).is_none());
            assert!(!s.acknowledge(g,true,true,true));assert!(!s.scrub(g,true));
            assert!(s.complete(t));assert!(!s.complete(t));
            for bits in 0..7{assert!(!s.acknowledge(g,bits&1!=0,bits&2!=0,bits&4!=0));}
            assert!(s.acknowledge(g,true,true,true));assert!(s.scrub(g,true));
        }
        #[test]fn foreign_identity_never_authorizes_or_acknowledges(){
            let mut a=slot();let mut b=Slot::new(0x28,0x180000,0x400000).unwrap();
            let ga=a.grant().unwrap();let gb=b.grant().unwrap();
            let tb=b.submit(gb).unwrap();
            assert!(a.submit(gb).is_none());assert!(!a.complete(tb));assert!(!a.revoke(gb));
            assert!(a.revoke(ga));assert!(!a.acknowledge(gb,true,true,true));assert!(!a.timeout(gb));
            assert!(a.acknowledge(ga,true,true,true));assert!(!a.scrub(gb,true));
            assert!(b.complete(tb));
        }
        #[test]fn timeout_and_dirty_scrub_permanently_quarantine(){
            for mode in 0..2{
                let mut s=slot();let g=s.grant().unwrap();assert!(s.revoke(g));
                if mode==0{assert!(s.timeout(g));}else{
                    assert!(s.acknowledge(g,true,true,true));assert!(!s.scrub(g,false));
                }
                assert!(s.grant().is_none());assert!(s.submit(g).is_none());
                assert!(!s.acknowledge(g,true,true,true));assert!(!s.scrub(g,true));
            }
        }
        #[test]fn exhausted_generations_and_sequences_never_wrap(){
            let mut s=slot();s.generation=u64::MAX;let g=s.grant().unwrap();
            assert!(s.revoke(g));assert!(s.acknowledge(g,true,true,true));
            assert!(!s.scrub(g,true));assert!(s.grant().is_none());
            let mut s=slot();s.sequence=u64::MAX;let g=s.grant().unwrap();
            assert!(s.submit(g).is_none());assert!(s.grant().is_none());assert!(!s.revoke(g));
            assert!(Slot::new(0x20,0,0x400000).is_none());
            assert!(Slot::new(0x20,0x170001,0x400000).is_none());
        }
    }
}
