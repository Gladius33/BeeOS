//! G05B.1: bounded synthetic comparison of five Rust code organizations.
//! Shared transition contract; no physical access, privilege or security proof.
#![allow(dead_code)]

pub const N: usize = 16;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { Empty, Active, Quarantined }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State { pub generation:u32, pub owner:u16, pub rights:u8, pub phase:Phase }
pub const INITIAL: State = State { generation:1, owner:0, rights:0, phase:Phase::Empty };
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Grant, Use, Revoke, Quarantine }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request { pub subject:usize, pub principal:u16, pub generation:u32,
    pub epoch:u32, pub rights:u8, pub action:Action }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome { Applied, Denied, Missing }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence { pub operation:usize, pub subject:usize, pub outcome:Outcome, pub generation:u32 }
pub const EMPTY_EVIDENCE: Evidence = Evidence { operation:0, subject:0, outcome:Outcome::Denied, generation:0 };
pub const EPOCH:u32=7;
pub const VARIANTS:[&str;7]=["procedural","object","functional","data-oriented","subject-oriented","actor-message","event-driven"];

// Identical semantics and policy cost in all variants. This isolates organization,
// not a comparison of competing authorization algorithms.
fn transition(mut s:State,r:Request)->(State,Outcome){
    if r.epoch!=EPOCH || r.generation!=s.generation || r.principal==0 ||
       r.rights==0 || r.rights&!3!=0 || s.phase==Phase::Quarantined {
        return (s,Outcome::Denied);
    }
    match r.action {
        Action::Grant if r.principal==1 && s.phase==Phase::Empty => {
            s.owner=r.principal;s.rights=r.rights;s.phase=Phase::Active;
        }
        Action::Use if s.phase==Phase::Active && s.owner==r.principal && s.rights&r.rights==r.rights => {}
        Action::Revoke if s.phase==Phase::Active && s.owner==r.principal => {
            s.owner=0;s.rights=0;
            match s.generation.checked_add(1){Some(g)=>{s.generation=g;s.phase=Phase::Empty;},
                None=>s.phase=Phase::Quarantined}
        }
        Action::Quarantine if r.principal==1 => {s.owner=0;s.rights=0;s.phase=Phase::Quarantined;}
        _=>return(s,Outcome::Denied)
    }
    (s,Outcome::Applied)
}
fn evidence(i:usize,r:Request,s:Option<State>,outcome:Outcome)->Evidence{
    Evidence{operation:i,subject:r.subject,outcome,generation:s.map_or(0,|x|x.generation)}
}
fn procedural(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=[INITIAL;N];
    for (i,&r) in req.iter().enumerate(){
        out[i]=if let Some(s)=world.get_mut(r.subject){
            let (next,o)=transition(*s,r);*s=next;evidence(i,r,Some(next),o)
        }else{evidence(i,r,None,Outcome::Missing)};
    }world
}
#[derive(Clone,Copy)]
struct Object(State);
impl Object{
    fn execute(&mut self,i:usize,r:Request)->Evidence{
        let (s,o)=transition(self.0,r);self.0=s;evidence(i,r,Some(s),o)
    }
}
fn object(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=[Object(INITIAL);N];
    for (i,&r) in req.iter().enumerate(){
        out[i]=world.get_mut(r.subject).map_or_else(||evidence(i,r,None,Outcome::Missing),|s|s.execute(i,r));
    }world.map(|s|s.0)
}
fn functional(req:&[Request],out:&mut [Evidence])->[State;N]{
    req.iter().copied().zip(out.iter_mut()).enumerate().fold([INITIAL;N],|mut world,(i,(r,e))|{
        *e=match world.get(r.subject).copied(){
            Some(s)=>{let (next,o)=transition(s,r);world[r.subject]=next;evidence(i,r,Some(next),o)}
            None=>evidence(i,r,None,Outcome::Missing)
        };world
    })
}
struct Columns{generation:[u32;N],owner:[u16;N],rights:[u8;N],phase:[Phase;N]}
impl Columns{
    fn new()->Self{Self{generation:[1;N],owner:[0;N],rights:[0;N],phase:[Phase::Empty;N]}}
    fn get(&self,i:usize)->State{State{generation:self.generation[i],owner:self.owner[i],rights:self.rights[i],phase:self.phase[i]}}
    fn put(&mut self,i:usize,s:State){self.generation[i]=s.generation;self.owner[i]=s.owner;self.rights[i]=s.rights;self.phase[i]=s.phase;}
}
fn data(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=Columns::new();
    for (i,&r) in req.iter().enumerate(){
        out[i]=if r.subject<N{let (s,o)=transition(world.get(r.subject),r);world.put(r.subject,s);evidence(i,r,Some(s),o)}
        else{evidence(i,r,None,Outcome::Missing)};
    }
    core::array::from_fn(|i|world.get(i))
}
struct SubjectId(usize);
struct Task { operation:usize, request:Request }
struct BoundTask<'a>{task:Task,subject:&'a mut State}
impl Task{
    fn bind<'a>(self,world:&'a mut [State;N],id:SubjectId)->Result<BoundTask<'a>,Evidence>{
        if id.0!=self.request.subject{return Err(evidence(self.operation,self.request,None,Outcome::Denied));}
        match world.get_mut(id.0){Some(subject)=>Ok(BoundTask{task:self,subject}),
            None=>Err(evidence(self.operation,self.request,None,Outcome::Missing))}
    }
}
impl BoundTask<'_>{
    fn execute(self)->Evidence{
        let r=self.task.request;let (next,o)=transition(*self.subject,r);*self.subject=next;
        evidence(self.task.operation,r,Some(next),o)
    }
}
fn subject(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=[INITIAL;N];
    for (operation,&request) in req.iter().enumerate(){
        let task=Task{operation,request};
        out[operation]=match task.bind(&mut world,SubjectId(request.subject)){
            Ok(bound)=>bound.execute(),Err(e)=>e
        };
    }world
}
// Synchronous single-owner actor mailboxes. Each request is a message;
// no thread scheduling, allocation or transport overhead is claimed.
#[derive(Clone,Copy)]
struct Actor { state:State, mailbox:Option<(usize,Request)> }
impl Actor {
    fn send(&mut self,operation:usize,request:Request)->Evidence{
        debug_assert!(self.mailbox.is_none());
        self.mailbox=Some((operation,request));
        let (i,r)=self.mailbox.take().unwrap();
        let (next,o)=transition(self.state,r);self.state=next;
        evidence(i,r,Some(next),o)
    }
}
fn actors(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=[Actor{state:INITIAL,mailbox:None};N];
    for (i,&r) in req.iter().enumerate(){
        out[i]=match world.get_mut(r.subject){Some(a)=>a.send(i,r),
            None=>evidence(i,r,None,Outcome::Missing)};
    }world.map(|a|a.state)
}
enum Event { Requested(usize,Request), Observed(Evidence) }
fn dispatch(world:&mut [State;N],event:Event)->Event{
    match event{
        Event::Requested(i,r)=>Event::Observed(match world.get_mut(r.subject){
            Some(s)=>{let (next,o)=transition(*s,r);*s=next;evidence(i,r,Some(next),o)}
            None=>evidence(i,r,None,Outcome::Missing)}),
        observed=>observed,
    }
}
fn events(req:&[Request],out:&mut [Evidence])->[State;N]{
    let mut world=[INITIAL;N];
    for (i,&r) in req.iter().enumerate(){
        let Event::Observed(e)=dispatch(&mut world,Event::Requested(i,r)) else{unreachable!()};
        out[i]=e;
    }world
}
pub fn run(variant:usize,req:&[Request],out:&mut [Evidence])->Option<[State;N]>{
    if req.len()!=out.len(){return None;}
    Some(match variant{0=>procedural(req,out),1=>object(req,out),2=>functional(req,out),
        3=>data(req,out),4=>subject(req,out),5=>actors(req,out),6=>events(req,out),_=>return None})
}
// Fixed workload with positive controls, stale generation, wrong epoch,
// unauthorized use, missing subjects and quarantine. No device I/O.
pub fn workload(i:usize)->Request{
    let subject=(i/8)%N;let generation=((i/(8*N))%4+1) as u32;
    let (action,principal,rights,epoch,gen,target)=match i%8{
        0=>(Action::Grant,1,3,EPOCH,generation,subject),
        1=>(Action::Use,1,1,EPOCH,generation,subject),
        2=>(Action::Use,2,1,EPOCH,generation,subject),
        3=>(Action::Use,1,2,EPOCH+1,generation,subject),
        4=>(Action::Revoke,1,1,EPOCH,generation,subject),
        5=>(Action::Use,1,1,EPOCH,generation,subject),
        6=>(Action::Grant,1,1,EPOCH,generation,subject),
        _=>(Action::Quarantine,1,1,EPOCH,generation,N),
    };Request{subject:target,principal,generation:gen,epoch,rights,action}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn equivalent_full_trace(){
        let req:[Request;1024]=core::array::from_fn(workload);
        let mut baseline=[EMPTY_EVIDENCE;1024];let state=run(0,&req,&mut baseline).unwrap();
        for v in 1..VARIANTS.len(){let mut actual=[EMPTY_EVIDENCE;1024];assert_eq!(run(v,&req,&mut actual),Some(state));assert_eq!(actual,baseline);}
        assert_eq!(baseline[0].outcome,Outcome::Applied);assert_eq!(baseline[1].outcome,Outcome::Applied);
        assert_eq!(baseline[2].outcome,Outcome::Denied);assert_eq!(baseline[3].outcome,Outcome::Denied);
        assert_eq!(baseline[4].outcome,Outcome::Applied);assert_eq!(baseline[5].outcome,Outcome::Denied);
        assert_eq!(baseline[7].outcome,Outcome::Missing);
    }
    #[test]fn explicit_quarantine_and_cross_subject_trace(){
        let mut req=[workload(0);5];
        req[1].action=Action::Quarantine;
        req[2].action=Action::Use;
        req[3].subject=1;
        req[4].subject=1;req[4].action=Action::Use;
        let mut baseline=[EMPTY_EVIDENCE;5];let state=run(0,&req,&mut baseline).unwrap();
        assert_eq!(state[0].phase,Phase::Quarantined);
        assert_eq!(baseline[2].outcome,Outcome::Denied);
        assert_eq!(baseline[4].outcome,Outcome::Applied);
        for v in 1..VARIANTS.len(){let mut trace=[EMPTY_EVIDENCE;5];
            assert_eq!(run(v,&req,&mut trace),Some(state));assert_eq!(trace,baseline);}
    }
    #[test]fn quarantine_and_generation_exhaustion(){
        let r=Request{subject:0,principal:1,generation:u32::MAX,epoch:EPOCH,rights:1,action:Action::Revoke};
        let s=State{generation:u32::MAX,owner:1,rights:1,phase:Phase::Active};
        let (next,o)=transition(s,r);assert_eq!(o,Outcome::Applied);assert_eq!(next.phase,Phase::Quarantined);
        assert_eq!(transition(next,r),(next,Outcome::Denied));
    }
    #[test]fn invalid_variant_and_output_size_do_not_execute(){
        let mut e=[EMPTY_EVIDENCE;1];assert_eq!(run(VARIANTS.len(),&[workload(0)],&mut e),None);
        assert_eq!(run(0,&[],&mut e),None);assert_eq!(e,[EMPTY_EVIDENCE]);
    }
    #[test]fn wrong_subject_binding_is_denied(){
        let mut world=[INITIAL;N];
        let t=Task{operation:0,request:workload(0)};
        assert!(matches!(t.bind(&mut world,SubjectId(1)),Err(Evidence{outcome:Outcome::Denied,..})));
        assert_eq!(world,[INITIAL;N]);
    }
}
