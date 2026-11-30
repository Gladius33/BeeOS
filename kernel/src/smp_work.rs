//! Bounded concurrent kernel-work witness; not a general task scheduler.
//! Only trusted CPU slots enter. No user tasks, dynamic frames or device DMA.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
const MAX_CPUS:usize=4;
const ROUNDS:usize=64;
const TASKS:usize=MAX_CPUS*ROUNDS;
const SPINS:usize=20_000_000;
pub(crate) struct Work {
    count:AtomicUsize,
    arrivals:AtomicU64,
    done:AtomicU64,
    next:AtomicUsize,
    tasks:[AtomicU64;TASKS],
    mail:[AtomicU64;MAX_CPUS],
}
impl Work {
    pub(crate) const fn new()->Self {
        Self{count:AtomicUsize::new(0),arrivals:AtomicU64::new(0),done:AtomicU64::new(0),
            next:AtomicUsize::new(0),tasks:[const{AtomicU64::new(0)};TASKS],
            mail:[const{AtomicU64::new(0)};MAX_CPUS]}
    }
    // One-shot state, published before secondary CPUs are launched.
    pub(crate) fn prepare(&self,count:usize)->bool {
        (2..=MAX_CPUS).contains(&count) &&
            self.count.compare_exchange(0,count,Ordering::Release,Ordering::Relaxed).is_ok()
    }
    fn token(slot:usize,index:usize)->u64 { ((slot as u64+1)<<32)|(index as u64+1) }
    fn wait(mut ready:impl FnMut()->bool)->bool {
        for _ in 0..SPINS {
            if ready(){return true;}
            core::hint::spin_loop();
        }
        false
    }
    pub(crate) fn worker(&self,slot:usize)->bool {
        let n=self.count.load(Ordering::Acquire);
        if !(2..=MAX_CPUS).contains(&n) || slot>=n {return false;}
        let bit=1u64<<slot;
        let mask=(1u64<<n)-1;
        if self.arrivals.fetch_or(bit,Ordering::AcqRel)&bit!=0 {return false;}
        if !Self::wait(||self.arrivals.load(Ordering::Acquire)==mask){return false;}
        let peer=(slot+1)%n;
        let prev=(slot+n-1)%n;
        for round in 0..ROUNDS {
            // Fixed quota per CPU, atomic shared ticket assignment. Every
            // ticket must be claimed once, with its exact index and owner.
            let i=self.next.fetch_add(1,Ordering::AcqRel);
            if i>=n*ROUNDS || self.tasks[i].compare_exchange(0,Self::token(slot,i),Ordering::Release,Ordering::Relaxed).is_err(){return false;}
            // One-slot SPSC mailbox for each CPU. Never overwrite unread data.
            let msg=Self::token(slot,round);
            if !Self::wait(||self.mail[peer].compare_exchange(0,msg,Ordering::Release,Ordering::Relaxed).is_ok()){return false;}
            let mut received=0;
            if !Self::wait(||{received=self.mail[slot].swap(0,Ordering::AcqRel);received!=0}) ||
                received!=Self::token(prev,round) {return false;}
        }
        self.done.fetch_or(bit,Ordering::Release)&bit==0
    }
    pub(crate) fn verify(&self)->bool {
        let n=self.count.load(Ordering::Acquire);
        if !(2..=MAX_CPUS).contains(&n){return false;}
        let mask=(1u64<<n)-1;
        if self.done.load(Ordering::Acquire)!=mask || self.arrivals.load(Ordering::Acquire)!=mask ||
           self.next.load(Ordering::Acquire)!=n*ROUNDS {return false;}
        let mut counts=[0usize;MAX_CPUS];
        for i in 0..TASKS {
            let t=self.tasks[i].load(Ordering::Acquire);
            if i>=n*ROUNDS {if t!=0{return false;}continue;}
            let owner=(t>>32) as usize;
            if owner==0 || owner>n || t!=Self::token(owner-1,i) {return false;}
            counts[owner-1]+=1;
        }
        counts[..n].iter().all(|&x|x==ROUNDS) &&
            counts[n..].iter().all(|&x|x==0) &&
            self.mail.iter().all(|x|x.load(Ordering::Acquire)==0)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn run(n:usize){
        let w=Work::new();assert!(w.prepare(n));assert!(!w.verify());
        std::thread::scope(|s|{
            let mut handles=Vec::new();
            for i in 0..n {let w=&w;handles.push(s.spawn(move||w.worker(i)));}
            for h in handles {assert!(h.join().unwrap());}
        });
        assert!(w.verify());assert!(!w.worker(0));assert!(!w.prepare(n));
    }
    #[test] fn two_workers(){run(2);}
    #[test] fn four_workers(){run(4);}
    #[test] fn invalid_count_slot_and_unprepared(){let w=Work::new();assert!(!w.prepare(0));assert!(!w.prepare(5));assert!(!w.worker(0));assert!(w.prepare(2));assert!(!w.worker(2));assert!(!w.verify());}
}
