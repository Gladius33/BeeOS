//! Bounded cooperative SMP scheduler for trusted, resumable kernel work.
//! Calls require IRQs masked and no recursion. No user context switch here.
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
const CPUS:usize=4;
const TASKS:usize=16;
const STEPS:u32=8;
const SPINS:usize=20_000_000;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum State { Unused, Ready, Running, Blocked, Exited }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Lease { id:usize, cpu:usize, seq:u32, value:u64 }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Action { Yield(u8), Block(u8), Exit }
#[derive(Clone,Copy)]
struct Task {
    state:State, mask:u8, seq:u32, value:u64, last:Option<usize>,
    migrations:u32, blocks:u32, wakes:u32,
}
const EMPTY:Task=Task{state:State::Unused,mask:0,seq:0,value:0,last:None,migrations:0,blocks:0,wakes:0};
struct Inner {
    cpus:usize, tasks:[Task;TASKS], current:[Option<Lease>;CPUS], cursor:usize,
}
impl Inner {
    const fn new()->Self{Self{cpus:0,tasks:[EMPTY;TASKS],current:[None;CPUS],cursor:0}}
    fn valid_mask(&self,mask:u8)->bool{mask!=0 && mask&!((1u8<<self.cpus)-1)==0}
}
pub(crate) struct Scheduler { locked:AtomicBool, inner:UnsafeCell<Inner> }
// SAFETY: every access to Inner occurs under the exclusive acquire/release lock;
// no reference to Inner escapes with_lock, and no work callback runs under it.
unsafe impl Sync for Scheduler {}
struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_>{fn drop(&mut self){self.0.store(false,Ordering::Release);}}
impl Scheduler {
    pub(crate) const fn new()->Self{Self{locked:AtomicBool::new(false),inner:UnsafeCell::new(Inner::new())}}
    fn with_lock<T>(&self,f:impl FnOnce(&mut Inner)->T)->Option<T>{
        for _ in 0..SPINS {
            if self.locked.compare_exchange_weak(false,true,Ordering::Acquire,Ordering::Relaxed).is_ok(){
                let _guard=Guard(&self.locked);
                return Some(f(unsafe{&mut *self.inner.get()}));
            }
            core::hint::spin_loop();
        }
        None
    }
    pub(crate) fn prepare(&self,n:usize)->bool{
        self.with_lock(|s|{if s.cpus!=0 || !(2..=CPUS).contains(&n){return false;}s.cpus=n;true}).unwrap_or(false)
    }
    // Never recycle a task ID in this bounded implementation.
    pub(crate) fn spawn(&self,mask:u8,value:u64)->Option<usize>{
        self.with_lock(|s|{
            if !s.valid_mask(mask){return None;}
            let i=s.tasks.iter().position(|t|t.state==State::Unused)?;
            s.tasks[i]=Task{state:State::Ready,mask,value,..EMPTY};
            Some(i)
        }).flatten()
    }
    // Outer None: invalid CPU, outstanding lease or lock timeout.
    // Some(None): no runnable task for this CPU.
    pub(crate) fn dispatch(&self,cpu:usize)->Option<Option<Lease>>{
        self.with_lock(|s|{
            if cpu>=s.cpus || s.current[cpu].is_some(){return None;}
            for k in 0..TASKS {
                let i=(s.cursor+k)%TASKS;
                let t=&mut s.tasks[i];
                if t.state!=State::Ready || t.mask&(1<<cpu)==0{continue;}
                let Some(seq)=t.seq.checked_add(1) else{return None;};
                if t.last.is_some_and(|p|p!=cpu){t.migrations+=1;}
                t.last=Some(cpu);t.seq=seq;t.state=State::Running;
                let l=Lease{id:i,cpu,seq,value:t.value};
                s.current[cpu]=Some(l);s.cursor=(i+1)%TASKS;
                return Some(Some(l));
            }
            Some(None)
        }).flatten()
    }
    // A dispatch lease is consumed exactly once, by its assigned trusted CPU.
    pub(crate) fn complete(&self,cpu:usize,l:Lease,value:u64,action:Action)->bool{
        self.with_lock(|s|{
            if cpu>=s.cpus || l.cpu!=cpu || s.current[cpu]!=Some(l){return false;}
            let mask=match action{Action::Yield(m)|Action::Block(m)=>m,Action::Exit=>0};
            if action!=Action::Exit && !s.valid_mask(mask){return false;}
            let t=&mut s.tasks[l.id];
            if t.state!=State::Running || t.seq!=l.seq{return false;}
            t.value=value;t.mask=mask;
            t.state=match action{Action::Yield(_)=>State::Ready,Action::Block(_)=>{t.blocks+=1;State::Blocked},Action::Exit=>State::Exited};
            s.current[cpu]=None;true
        }).unwrap_or(false)
    }
    pub(crate) fn wake(&self,id:usize,seq:u32)->bool{
        self.with_lock(|s|{
            let Some(t)=s.tasks.get_mut(id)else{return false;};
            if t.state!=State::Blocked || t.seq!=seq{return false;}
            t.state=State::Ready;t.wakes+=1;true
        }).unwrap_or(false)
    }
    fn blocked_for(&self,cpu:usize)->Option<Option<(usize,u32)>>{
        self.with_lock(|s|{
            if cpu>=s.cpus{return None;}
            Some(s.tasks.iter().enumerate().find(|(_,t)|t.state==State::Blocked && t.mask&(1<<cpu)!=0)
                 .map(|(i,t)|(i,t.seq)))
        }).flatten()
    }
    fn all_exited(&self)->Option<bool>{
        self.with_lock(|s|s.tasks.iter().all(|t|matches!(t.state,State::Unused|State::Exited)))
    }
    fn next_value(id:usize,seq:u32,v:u64)->u64{
        v.rotate_left(7).wrapping_add(((id as u64+1)<<32)|u64::from(seq))^0xbee0_cafe_1234_5678
    }
    // Guest witness: 16 resumable jobs. Force every continuation to a
    // different CPU. A blocked job is woken by the destination CPU.
    pub(crate) fn prepare_witness(&self,n:usize)->bool{
        self.prepare(n) && (0..TASKS).all(|i|self.spawn(1<<(i%n),i as u64)==Some(i))
    }
    pub(crate) fn worker(&self,cpu:usize,n:usize)->bool{
        if !(2..=CPUS).contains(&n)||cpu>=n{return false;}
        for _ in 0..SPINS {
            let Some(blocked)=self.blocked_for(cpu)else{return false;};
            if let Some((id,seq))=blocked {
                // A competing legitimate wake is harmless; a stale one
                // never changes a later block generation.
                let _=self.wake(id,seq);
            }
            let Some(l)=self.dispatch(cpu)else{return false;};
            if let Some(l)=l{
                let value=Self::next_value(l.id,l.seq,l.value);
                let next=1<<((cpu+1)%n);
                let action=if l.seq==STEPS{Action::Exit}
                    else if l.seq%2==1{Action::Block(next)}else{Action::Yield(next)};
                if !self.complete(cpu,l,value,action){return false;}
            } else {
                match self.all_exited(){Some(true)=>return true,Some(false)=>core::hint::spin_loop(),None=>return false}
            }
        }
        false
    }
    pub(crate) fn verify_witness(&self)->bool{
        self.with_lock(|s|{
            s.current.iter().all(Option::is_none) &&
            s.tasks.iter().enumerate().all(|(i,t)|{
                let expected=(1..=STEPS).fold(i as u64,|v,seq|Self::next_value(i,seq,v));
                t.state==State::Exited && t.seq==STEPS && t.value==expected &&
                t.migrations==STEPS-1 && t.blocks==4 && t.wakes==4
            })
        }).unwrap_or(false)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn lease_owner_stale_and_affinity(){
        let s=Scheduler::new();assert!(s.prepare(2));assert_eq!(s.spawn(1,9),Some(0));
        assert_eq!(s.dispatch(1),Some(None));
        let a=s.dispatch(0).unwrap().unwrap();assert_eq!(s.dispatch(0),None);
        assert!(!s.complete(1,a,9,Action::Exit));assert!(!s.complete(0,a,9,Action::Yield(4)));
        assert!(s.complete(0,a,10,Action::Yield(2)));assert!(!s.complete(0,a,9,Action::Exit));
        let b=s.dispatch(1).unwrap().unwrap();assert_eq!(b.value,10);assert_ne!(a,b);
        assert!(s.complete(1,b,11,Action::Exit));assert_eq!(s.dispatch(1),Some(None));
    }
    #[test] fn block_wake_and_stale_sequence(){
        let s=Scheduler::new();assert!(s.prepare(2));let i=s.spawn(3,0).unwrap();
        let a=s.dispatch(0).unwrap().unwrap();assert!(s.complete(0,a,1,Action::Block(2)));
        assert_eq!(s.dispatch(1),Some(None));assert!(!s.wake(i,a.seq+1));assert!(s.wake(i,a.seq));
        assert!(!s.wake(i,a.seq));let b=s.dispatch(1).unwrap().unwrap();
        assert!(s.complete(1,b,2,Action::Block(1)));assert!(!s.wake(i,a.seq));assert!(s.wake(i,b.seq));
        let c=s.dispatch(0).unwrap().unwrap();assert!(s.complete(0,c,3,Action::Exit));assert!(!s.wake(i,c.seq));
    }
    #[test] fn invalid_and_capacity(){
        let s=Scheduler::new();assert_eq!(s.spawn(1,0),None);assert!(!s.prepare(5));assert!(s.prepare(2));assert!(!s.prepare(2));
        assert_eq!(s.spawn(0,0),None);assert_eq!(s.spawn(4,0),None);assert_eq!(s.dispatch(2),None);
        for i in 0..TASKS{assert_eq!(s.spawn(3,0),Some(i));}assert_eq!(s.spawn(3,0),None);
    }
    #[test] fn concurrent_claim_exactly_once(){
        let s=Scheduler::new();assert!(s.prepare(4));assert_eq!(s.spawn(15,0),Some(0));
        std::thread::scope(|scope|{
            let mut hs=Vec::new();
            for cpu in 0..4{let s=&s;hs.push(scope.spawn(move||s.dispatch(cpu).unwrap()));}
            let leases:Vec<_>=hs.into_iter().filter_map(|h|h.join().unwrap()).collect();
            assert_eq!(leases.len(),1);let l=leases[0];assert!(s.complete(l.cpu,l,0,Action::Exit));
        });
    }
    fn run(n:usize){
        let s=Scheduler::new();assert!(s.prepare_witness(n));assert!(!s.verify_witness());
        std::thread::scope(|scope|{
            let mut hs=Vec::new();for cpu in 0..n{let s=&s;hs.push(scope.spawn(move||s.worker(cpu,n)));}
            for h in hs{assert!(h.join().unwrap());}
        });
        assert!(s.verify_witness());
    }
    #[test] fn two_cpu_migration(){run(2);}
    #[test] fn four_cpu_migration(){run(4);}
}
