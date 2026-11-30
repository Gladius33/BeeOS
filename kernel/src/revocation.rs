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
