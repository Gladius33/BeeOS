//! Narrow three-level legacy VT-d table plan, no live publication.
//! The caller owns six distinct pinned pages and must independently prove
//! that the data frame is dedicated to the isolated DMA fixture.
pub(crate) const IOVA:u64=0x400000;
const SID:usize=0x20;
const DOMAIN:u64=1;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Rights{Read,Write,ReadWrite}
impl Rights{fn bits(self)->u64{match self{Self::Read=>1,Self::Write=>2,Self::ReadWrite=>3}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Address,Capability}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Probe{Lower,Upper,Table(usize)}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Plan{pages:[u64;6],rights:Rights}
impl Plan{
    // Page roles: root, context, L3, L2, L1, dedicated data frame.
    pub(crate) fn new(pages:[u64;6],rights:Rights,sagaw:u8,mgaw:u8,domains:u32)->Result<Self,Error>{
        if sagaw&2==0 || mgaw<39 || domains<2{return Err(Error::Capability);}
        for (i,&p) in pages.iter().enumerate(){
            if !(0x100000..0x200000).contains(&p) || p&4095!=0 || pages[..i].contains(&p){
                return Err(Error::Address);
            }
        }
        Ok(Self{pages,rights})
    }
    /// A new static plan for the same pinned pages. Caller must verify
    /// absent context and acknowledged invalidation before editing a leaf.
    pub(crate) fn with_rights(self,rights:Rights)->Self{Self{rights,..self}}
    pub(crate) fn permits(self,write:bool)->bool{
        self.rights.bits()&if write{2}else{1}!=0
    }
    /// Only the two adjacent IOVAs and the five pinned table addresses.
    /// No arbitrary caller-controlled DMA address is accepted.
    pub(crate) fn probe_iova(&self,probe:Probe)->Option<u64>{
        match probe{
            Probe::Lower=>Some(IOVA-4096),Probe::Upper=>Some(IOVA+4096),
            Probe::Table(i) if i<5=>Some(self.pages[i]),
            Probe::Table(_)=>None,
        }
    }
    /// Exact expected words. The context remains absent until deliberately
    /// published; after clearing it, leave all other pages pinned.
    pub(crate) fn word(&self,table:usize,index:usize,present:bool)->Option<u64>{
        if table>=5 || index>=512{return None;}
        Some(match (table,index){
            (0,0)=>self.pages[1]|1,
            (1,i) if present && i==2*SID=>self.pages[2]|1,
            (1,i) if present && i==2*SID+1=>(DOMAIN<<8)|1,
            (2,0)=>self.pages[3]|3,
            (3,2)=>self.pages[4]|3,
            (4,0)=>self.pages[5]|self.rights.bits(),
            _=>0,
        })
    }
    pub(crate) fn verify(&self,present:bool,mut read:impl FnMut(u64,usize)->u64)->bool{
        (0..5).all(|t|(0..512).all(|i|read(self.pages[t],i)==self.word(t,i,present).unwrap()))
    }
}
/// Two independent fixed bus-zero EDU requesters; model only. The caller
/// must prove both identities, routing, quiescence and permanent page
/// ownership before any future publication. Do not use in ordinary boot.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) struct DualPlan{pages:[u64;10],rights:[Rights;2]}
#[allow(dead_code)]
impl DualPlan{
    // Roles: root, context, A-L3/L2/L1/data, B-L3/L2/L1/data.
    // Requester A 00:04.0 -> domain 1; B 00:05.0 -> domain 2.
    // Both receive the same IOVA, backed by different physical frames.
    pub(crate) fn new(pages:[u64;10],rights:[Rights;2],sagaw:u8,mgaw:u8,domains:u32)->Result<Self,Error>{
        if sagaw&2==0 || mgaw<39 || domains<3{return Err(Error::Capability);}
        for (i,&p) in pages.iter().enumerate(){
            if !(0x100000..0x200000).contains(&p) || p&4095!=0 || pages[..i].contains(&p){
                return Err(Error::Address);
            }
        }
        Ok(Self{pages,rights})
    }
    /// Fixed foreign data-frame address, used as an unmapped IOVA.
    /// No arbitrary address or table role is accepted.
    pub(crate) fn peer_iova(&self,requester:usize)->Option<u64>{
        match requester{0=>Some(self.pages[9]),1=>Some(self.pages[5]),_=>None}
    }
    /// Mask bit 0/1 publishes only the corresponding requester context.
    /// No data frame can be mistaken for a translation table.
    pub(crate) fn word(&self,table:usize,index:usize,mask:u8)->Option<u64>{
        if table>=10 || table==5 || table==9 || index>=512 || mask&!3!=0{return None;}
        if table==0{return Some(if index==0{self.pages[1]|1}else{0});}
        if table==1{
            for d in 0..2{
                let sid=0x20+8*d;
                let start=2+4*d;
                if mask&(1<<d)!=0{
                    if index==2*sid{return Some(self.pages[start]|1);}
                    if index==2*sid+1{return Some((((d+1) as u64)<<8)|1);}
                }
            }
            return Some(0);
        }
        let d=if table<6{0}else{1};
        let start=2+4*d;
        Some(match (table-start,index){
            (0,0)=>self.pages[start+1]|3,
            (1,2)=>self.pages[start+2]|3,
            (2,0)=>self.pages[start+3]|self.rights[d].bits(),
            _=>0,
        })
    }
    pub(crate) fn verify(&self,mask:u8,mut read:impl FnMut(u64,usize)->u64)->bool{
        if mask&!3!=0{return false;}
        [0,1,2,3,4,6,7,8].iter().all(|&t|
            (0..512).all(|i|self.word(t,i,mask)==Some(read(self.pages[t],i))))
    }
}
/// Trusted monitor-only table access contract. The caller must enforce
/// exclusive ownership, permanent pinning, verified physical identity and
/// requester quiescence. These methods do not establish those properties.
#[allow(dead_code)]
pub(crate) trait DualTableAccess{
    fn read(&mut self,pa:u64,index:usize)->u64;
    fn write(&mut self,pa:u64,index:usize,value:u64);
    /// Publish CPU writes before any present bit or invalidation request.
    fn synchronize(&mut self)->bool;
    /// Acknowledge context-cache and IOTLB invalidation with TE still enabled.
    fn invalidate(&mut self)->bool;
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum PublishError{State,Readback,Synchronize,Invalidate}
#[allow(dead_code)]
impl DualPlan{
    /// Prepare six lower tables only after an exact deny-all root/context
    /// and six previously zero pages have been checked. No context publication.
    /// On any error the entire allocation stays pinned and must be quarantined.
    pub(crate) fn prepare(&self,a:&mut impl DualTableAccess)->Result<(),PublishError>{
        for i in 0..512{
            if Some(a.read(self.pages[0],i))!=self.word(0,i,0) || a.read(self.pages[1],i)!=0 ||
                [2,3,4,6,7,8].iter().any(|&t|a.read(self.pages[t],i)!=0){
                return Err(PublishError::State);
            }
        }
        // Leaf first; no requester context can reference these tables yet.
        for t in [4,3,2,8,7,6]{
            for i in 0..512{a.write(self.pages[t],i,self.word(t,i,0).ok_or(PublishError::State)?);}
        }
        if !a.synchronize(){return Err(PublishError::Synchronize);}
        if !self.verify(0,|p,i|a.read(p,i)){return Err(PublishError::Readback);}
        Ok(())
    }
    /// Exactly one context changes. Present is published last and removed
    /// first. The peer context and every lower-table word must stay unchanged.
    /// All failures are terminal to the caller; no retry/rollback/reuse.
    pub(crate) fn transition(&self,a:&mut impl DualTableAccess,from:u8,to:u8)->Result<(),PublishError>{
        if from&!3!=0 || to&!3!=0 || (from^to).count_ones()!=1 ||
            !self.verify(from,|p,i|a.read(p,i)){return Err(PublishError::State);}
        let d=(from^to).trailing_zeros() as usize;
        let lo=2*(0x20+8*d);
        let hi=lo+1;
        let context=self.pages[1];
        let (first,second)=if to&(1<<d)!=0{(hi,lo)}else{(lo,hi)};
        a.write(context,first,self.word(1,first,to).ok_or(PublishError::State)?);
        if !a.synchronize(){return Err(PublishError::Synchronize);}
        a.write(context,second,self.word(1,second,to).ok_or(PublishError::State)?);
        if !a.synchronize(){return Err(PublishError::Synchronize);}
        if !self.verify(to,|p,i|a.read(p,i)){return Err(PublishError::Readback);}
        if !a.invalidate(){return Err(PublishError::Invalidate);}
        if !self.verify(to,|p,i|a.read(p,i)){return Err(PublishError::Readback);}
        Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn pages()->[u64;6]{[0x110000,0x120000,0x130000,0x140000,0x150000,0x160000]}
    fn dual_pages()->[u64;10]{[0x110000,0x111000,0x112000,0x113000,0x114000,0x115000,
        0x116000,0x117000,0x118000,0x119000]}
    struct TableFake{
        pages:[u64;10],words:[[u64;512];10],
        events:Vec<(u8,usize,usize,u64)>,fail_sync:bool,fail_inv:bool,corrupt_after_inv:bool,
    }
    impl TableFake{
        fn new()->Self{
            let pages=dual_pages();
            let mut s=Self{pages,words:[[0;512];10],events:Vec::new(),fail_sync:false,fail_inv:false,corrupt_after_inv:false};
            s.words[0][0]=pages[1]|1;s
        }
        fn role(&self,p:u64)->usize{self.pages.iter().position(|&a|a==p).unwrap()}
    }
    impl DualTableAccess for TableFake{
        fn read(&mut self,p:u64,i:usize)->u64{self.words[self.role(p)][i]}
        fn write(&mut self,p:u64,i:usize,v:u64){
            let t=self.role(p);assert!(t!=0 && t!=5 && t!=9);
            self.words[t][i]=v;self.events.push((0,t,i,v));
        }
        fn synchronize(&mut self)->bool{self.events.push((1,0,0,0));!self.fail_sync}
        fn invalidate(&mut self)->bool{
            self.events.push((2,0,0,0));
            if self.corrupt_after_inv{self.words[8][0]^=4096;}
            !self.fail_inv
        }
    }
    #[test]fn dual_publication_orders_present_bits_and_preserves_peer(){
        let mut a=TableFake::new();
        let p=DualPlan::new(a.pages,[Rights::ReadWrite;2],2,39,256).unwrap();
        assert_eq!(p.prepare(&mut a),Ok(()));
        assert_eq!(a.events.first().unwrap().1,4);
        assert!(p.verify(0,|pa,i|a.read(pa,i)));
        a.events.clear();
        assert_eq!(p.transition(&mut a,0,1),Ok(()));
        assert_eq!(a.events,vec![(0,1,65,0x101),(1,0,0,0),(0,1,64,a.pages[2]|1),(1,0,0,0),(2,0,0,0)]);
        assert_eq!(p.transition(&mut a,1,3),Ok(()));
        a.events.clear();
        assert_eq!(p.transition(&mut a,3,2),Ok(()));
        assert_eq!(a.events,vec![(0,1,64,0),(1,0,0,0),(0,1,65,0),(1,0,0,0),(2,0,0,0)]);
        assert!(p.verify(2,|pa,i|a.read(pa,i)));
        assert_eq!(p.transition(&mut a,2,0),Ok(()));
    }
    #[test]fn dual_publication_rejects_bad_state_before_writes(){
        let mut a=TableFake::new();
        let p=DualPlan::new(a.pages,[Rights::ReadWrite;2],2,39,256).unwrap();
        a.words[4][1]=3;
        assert_eq!(p.prepare(&mut a),Err(PublishError::State));assert!(a.events.is_empty());
        a.words[4][1]=0;
        assert_eq!(p.prepare(&mut a),Ok(()));a.events.clear();
        for (from,to) in [(0,0),(0,3),(0,4),(1,3)]{
            assert_eq!(p.transition(&mut a,from,to),Err(PublishError::State));assert!(a.events.is_empty());
        }
    }
    #[test]fn dual_publication_fails_closed_without_rollback(){
        for mode in 0..3{
            let mut a=TableFake::new();
            let p=DualPlan::new(a.pages,[Rights::ReadWrite;2],2,39,256).unwrap();
            assert!(p.prepare(&mut a).is_ok());a.events.clear();
            a.fail_sync=mode==0;a.fail_inv=mode==1;a.corrupt_after_inv=mode==2;
            let want=match mode{0=>PublishError::Synchronize,1=>PublishError::Invalidate,_=>PublishError::Readback};
            assert_eq!(p.transition(&mut a,0,1),Err(want));
            assert_eq!(a.events.len(),if mode==0{2}else{5});
            // No second present-bit write on failed first synchronization;
            // otherwise the allocation remains pinned in its uncertain state.
            assert_eq!(a.words[1][64]!=0,mode!=0);
        }
    }
    #[test]fn distinct_requesters_domains_and_same_iova_backed_by_distinct_frames(){
        let a=dual_pages();
        let p=DualPlan::new(a,[Rights::Read,Rights::Write],2,39,256).unwrap();
        assert_eq!(p.word(0,0,3),Some(a[1]|1));
        assert_eq!(p.word(1,64,3),Some(a[2]|1));assert_eq!(p.word(1,65,3),Some(0x101));
        assert_eq!(p.word(1,80,3),Some(a[6]|1));assert_eq!(p.word(1,81,3),Some(0x201));
        for (t,i,v) in [(2,0,a[3]|3),(3,2,a[4]|3),(4,0,a[5]|1),
            (6,0,a[7]|3),(7,2,a[8]|3),(8,0,a[9]|2)]{assert_eq!(p.word(t,i,3),Some(v));}
        for t in [0,1,2,3,4,6,7,8]{
            assert_eq!((0..512).filter(|&i|p.word(t,i,3)!=Some(0)).count(),if t==1{4}else{1});
        }
        assert!(p.word(5,0,3).is_none());assert!(p.word(9,0,3).is_none());
    }
    #[test]fn independent_context_publication_and_revocation(){
        let p=DualPlan::new(dual_pages(),[Rights::ReadWrite;2],2,39,3).unwrap();
        for mask in 0..4{
            for (d,start) in [(0,64),(1,80)]{
                assert_eq!(p.word(1,start,mask).unwrap()!=0,mask&(1<<d)!=0);
                assert_eq!(p.word(1,start+1,mask).unwrap()!=0,mask&(1<<d)!=0);
            }
            assert_eq!((0..512).filter(|&i|p.word(1,i,mask)!=Some(0)).count(),2*mask.count_ones() as usize);
        }
        assert!(p.word(1,64,4).is_none());assert!(!p.verify(4,|_,_|panic!()));
    }
    #[test]fn peer_probe_is_exact_and_never_uses_granted_iova(){
        let a=dual_pages();
        let p=DualPlan::new(a,[Rights::ReadWrite;2],2,39,256).unwrap();
        assert_eq!(p.peer_iova(0),Some(a[9]));
        assert_eq!(p.peer_iova(1),Some(a[5]));
        assert_ne!(p.peer_iova(0),Some(IOVA));
        assert_ne!(p.peer_iova(1),Some(IOVA));
        assert_eq!(p.peer_iova(2),None);
        assert_eq!(p.peer_iova(usize::MAX),None);
    }
    #[test]fn every_cross_domain_alias_and_invalid_page_rejected(){
        let a=dual_pages();
        for i in 0..10{
            for j in 0..i{
                let mut b=a;b[i]=b[j];
                assert_eq!(DualPlan::new(b,[Rights::ReadWrite;2],2,39,3),Err(Error::Address));
            }
            let mut b=a;b[i]+=1;
            assert_eq!(DualPlan::new(b,[Rights::ReadWrite;2],2,39,3),Err(Error::Address));
        }
        assert_eq!(DualPlan::new(a,[Rights::ReadWrite;2],2,39,2),Err(Error::Capability));
    }
    #[test]fn dual_readback_rejects_cross_domain_pointer_and_foreign_context(){
        let a=dual_pages();
        let p=DualPlan::new(a,[Rights::ReadWrite;2],2,39,256).unwrap();
        let read=|pa,i|p.word(a.iter().position(|&x|x==pa).unwrap(),i,3).unwrap();
        assert!(p.verify(3,read));assert!(!p.verify(1,read));
        assert!(!p.verify(3,|pa,i|if pa==a[1]&&i==80{a[2]|1}else{read(pa,i)}));
        assert!(!p.verify(3,|pa,i|if pa==a[8]&&i==0{a[5]|3}else{read(pa,i)}));
        assert!(!p.verify(3,|pa,i|if pa==a[1]&&i==96{a[2]|1}else{read(pa,i)}));
    }
    #[test]fn exact_one_requester_and_one_leaf(){
        for rights in [Rights::Read,Rights::Write,Rights::ReadWrite]{
            let p=Plan::new(pages(),rights,2,39,256).unwrap();
            assert_eq!(p.word(0,0,true),Some(0x120001));
            assert_eq!(p.word(1,64,true),Some(0x130001));
            assert_eq!(p.word(1,65,true),Some(0x101));
            assert_eq!(p.word(2,0,true),Some(0x140003));
            assert_eq!(p.word(3,2,true),Some(0x150003));
            assert_eq!(p.word(4,0,true),Some(0x160000|rights.bits()));
            assert_eq!((IOVA>>21)&511,2);
            for t in 0..5{
                assert_eq!((0..512).filter(|&i|p.word(t,i,true)!=Some(0)).count(),if t==1{2}else{1});
            }
            assert_eq!((0..512).filter(|&i|p.word(1,i,false)!=Some(0)).count(),0);
            assert!(p.word(5,0,true).is_none());
        }
    }
    #[test]fn permission_matrix_preserves_all_other_table_words(){
        let rw=Plan::new(pages(),Rights::ReadWrite,2,39,256).unwrap();
        for (rights,read,write) in [(Rights::Read,true,false),(Rights::Write,false,true),
            (Rights::ReadWrite,true,true)]{
            let p=rw.with_rights(rights);
            assert_eq!(p.permits(false),read);assert_eq!(p.permits(true),write);
            for t in 0..5{for i in 0..512{
                if (t,i)==(4,0){assert_eq!(p.word(t,i,true),Some(pages()[5]|rights.bits()));}
                else{assert_eq!(p.word(t,i,true),rw.word(t,i,true));}
            }}
        }
    }
    #[test]fn probe_addresses_are_bounded_and_never_granted(){
        let p=Plan::new(pages(),Rights::ReadWrite,2,39,256).unwrap();
        assert_eq!(p.probe_iova(Probe::Lower),Some(IOVA-4096));
        assert_eq!(p.probe_iova(Probe::Upper),Some(IOVA+4096));
        for i in 0..5{assert_eq!(p.probe_iova(Probe::Table(i)),Some(pages()[i]));}
        assert_eq!(p.probe_iova(Probe::Table(5)),None);
        assert_eq!(p.probe_iova(Probe::Table(usize::MAX)),None);
    }
    #[test]fn alias_and_unsupported_width_denied(){
        for i in 0..6{let mut a=pages();a[i]=0;assert!(Plan::new(a,Rights::Read,2,39,256).is_err());}
        let mut a=pages();a[5]=a[1];assert_eq!(Plan::new(a,Rights::Read,2,39,256),Err(Error::Address));
        for (s,m,d) in [(0,39,256),(2,38,256),(2,39,1)]{
            assert_eq!(Plan::new(pages(),Rights::Write,s,m,d),Err(Error::Capability));
        }
    }
    #[test]fn full_readback_rejects_stray_context_or_leaf(){
        let p=Plan::new(pages(),Rights::ReadWrite,2,39,256).unwrap();
        let read=|a,i|p.word(pages().iter().position(|&x|x==a).unwrap(),i,true).unwrap();
        assert!(p.verify(true,read));
        assert!(!p.verify(false,read));
        assert!(!p.verify(true,|a,i|if a==0x120000&&i==66{1}else{read(a,i)}));
        assert!(!p.verify(true,|a,i|if a==0x150000&&i==1{0x160003}else{read(a,i)}));
    }
}

// G05A.6d.5 — Intel VT-d architecture specification, section 9.9
// (remapped interrupt IRTE). Narrow fixed physical xAPIC destination,
// edge-triggered, fixed delivery; no posted interrupts, logical broadcast,
// source masks or source-validation bypass. No live table publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct Irte { low: u64, high: u64 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum IrteError { Vector, Destination, Source, Readback }

#[allow(dead_code)]
impl Irte {
    pub(crate) fn new(
        sid: u16, vector: u8, destination: u8,
        observed_sid: u16, reserved_vector: u8, allowed_apics: &[u8],
    ) -> Result<Self, IrteError> {
        if sid != observed_sid { return Err(IrteError::Source); }
        if !(0x40..=0xdf).contains(&vector) || vector != reserved_vector {
            return Err(IrteError::Vector);
        }
        if allowed_apics.is_empty() || allowed_apics.len() > 256 ||
            destination == 0xff || !allowed_apics.contains(&destination) {
            return Err(IrteError::Destination);
        }
        // P=1, FPD=0, DM=0, RH=0, TM=0, DLM=000, IM=0,
        // V[23:16], xAPIC DST[47:40], SID[79:64],
        // SQ=00 (all SID bits), SVT=01 (exact requester verification).
        Ok(Self { low: 1 | (u64::from(vector) << 16) |
            (u64::from(destination) << 40),
            high: u64::from(sid) | (1 << 18) })
    }
    pub(crate) fn words(self, present: bool) -> (u64, u64) {
        (if present { self.low } else { self.low & !1 }, self.high)
    }
    // Readback is exact: no masked reserved bits, posted mode or relaxed
    // source validation. The caller must separately prove cache state.
    pub(crate) fn verify(self, present: bool, words: (u64, u64))
        -> Result<(), IrteError>
    {
        if words == self.words(present) { Ok(()) } else { Err(IrteError::Readback) }
    }
    // An unused entry has no residual destination or source data.
    pub(crate) fn verify_empty(words: (u64,u64)) -> Result<(),IrteError> {
        if words == (0,0) { Ok(()) } else { Err(IrteError::Readback) }
    }
}

#[cfg(test)]
mod irte_encoding_tests {
    use super::*;
    fn plan() -> Irte { Irte::new(0x28,0x51,3,0x28,0x51,&[0,3]).unwrap() }
    #[test]
    fn exact_xapic_layout() {
        let p=plan();
        assert_eq!(p.words(true),(0x0000_0300_0051_0001,0x0004_0028));
        assert_eq!(p.words(false),(0x0000_0300_0051_0000,0x0004_0028));
        assert_eq!(p.verify(true,p.words(true)),Ok(()));
        assert_eq!(p.verify(false,p.words(false)),Ok(()));
    }
    #[test]
    fn forged_source_and_vector_denied() {
        assert_eq!(Irte::new(0x28,0x51,3,0x20,0x51,&[3]),Err(IrteError::Source));
        assert_eq!(Irte::new(0x28,0x51,3,0x28,0x52,&[3]),Err(IrteError::Vector));
        for v in [0,0x20,0x3f,0xe0,0xff] {
            assert_eq!(Irte::new(0x28,v,3,0x28,v,&[3]),Err(IrteError::Vector));
        }
    }
    #[test]
    fn foreign_broadcast_and_unbounded_cpu_inventory_denied() {
        for (d, allowed) in [(3,&[0u8][..]),(0xff,&[0xffu8][..]),(3,&[][..])] {
            assert_eq!(Irte::new(0x28,0x51,d,0x28,0x51,allowed),Err(IrteError::Destination));
        }
        assert_eq!(Irte::new(0x28,0x51,3,0x28,0x51,&[3;257]),Err(IrteError::Destination));
    }
    #[test]
    fn each_single_bit_corruption_denied() {
        let p=plan(); let (lo,hi)=p.words(true);
        for bit in 0..64 {
            assert_eq!(p.verify(true,(lo^(1u64<<bit),hi)),Err(IrteError::Readback));
            assert_eq!(p.verify(true,(lo,hi^(1u64<<bit))),Err(IrteError::Readback));
        }
        assert_eq!(p.verify(false,p.words(true)),Err(IrteError::Readback));
        assert_eq!(Irte::verify_empty((0,0)),Ok(()));
        assert_eq!(Irte::verify_empty(p.words(false)),Err(IrteError::Readback));
    }
}

// G05A.6d.8 — serialized IRTE publication model. Sole monitor ownership,
// endpoint masked and drained, pinned table, CPU cache visibility and
// global IEC completion are backend obligations. Not live IRTA activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum IrPublishError { State, Mask, Readback, Sync, Invalidate }
#[allow(dead_code)]
pub(crate) trait IrTableAccess {
    fn masked_and_owned(&mut self, slot:u16)->bool;
    fn read_entry(&mut self, slot:u16)->Option<(u64,u64)>;
    fn write_word(&mut self, slot:u16, high:bool, value:u64)->bool;
    fn synchronize(&mut self)->bool;
    fn invalidate_iec(&mut self)->bool;
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
enum IrPublishState { Empty, Present(Irte), Quarantined }
#[allow(dead_code)]
pub(crate) struct IrPublication { slot:u16, state:IrPublishState }
#[allow(dead_code)]
impl IrPublication {
    pub(crate) fn new(slot:u16,entries:u32)->Option<Self>{
        if entries<2 || entries>65536 || !entries.is_power_of_two() || u32::from(slot)>=entries{return None;}
        Some(Self{slot,state:IrPublishState::Empty})
    }
    pub(crate) fn publish(&mut self, p:Irte, b:&mut impl IrTableAccess)->Result<(),IrPublishError>{
        if self.state!=IrPublishState::Empty{return Err(IrPublishError::State);}
        let r=self.publish_inner(p,b);
        self.state=if r.is_ok(){IrPublishState::Present(p)}else{IrPublishState::Quarantined};
        r
    }
    fn publish_inner(&self,p:Irte,b:&mut impl IrTableAccess)->Result<(),IrPublishError>{
        let s=self.slot;
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some((0,0)){return Err(IrPublishError::Readback);}
        let (lo,hi)=p.words(false);
        if !b.write_word(s,true,hi)||!b.write_word(s,false,lo)||!b.synchronize(){
            return Err(IrPublishError::Sync);}
        if b.read_entry(s)!=Some((lo,hi)){return Err(IrPublishError::Readback);}
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some((lo,hi)){return Err(IrPublishError::Readback);}
        if !b.write_word(s,false,lo|1)||!b.synchronize(){return Err(IrPublishError::Sync);}
        if !b.invalidate_iec(){return Err(IrPublishError::Invalidate);}
        if b.read_entry(s)!=Some(p.words(true)){return Err(IrPublishError::Readback);}
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some(p.words(true)){return Err(IrPublishError::Readback);}
        Ok(())
    }
    pub(crate) fn revoke(&mut self,b:&mut impl IrTableAccess)->Result<(),IrPublishError>{
        let IrPublishState::Present(p)=self.state else{return Err(IrPublishError::State);};
        let r=self.revoke_inner(p,b);
        self.state=if r.is_ok(){IrPublishState::Empty}else{IrPublishState::Quarantined};
        r
    }
    fn revoke_inner(&self,p:Irte,b:&mut impl IrTableAccess)->Result<(),IrPublishError>{
        let s=self.slot;
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some(p.words(true)){return Err(IrPublishError::Readback);}
        let (lo,hi)=p.words(false);
        if !b.write_word(s,false,lo)||!b.synchronize(){return Err(IrPublishError::Sync);}
        if b.read_entry(s)!=Some((lo,hi)){return Err(IrPublishError::Readback);}
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some((lo,hi)){return Err(IrPublishError::Readback);}
        if !b.invalidate_iec(){return Err(IrPublishError::Invalidate);}
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        // Never erase a foreign entry installed during the invalidation.
        if b.read_entry(s)!=Some((lo,hi)){return Err(IrPublishError::Readback);}
        if !b.write_word(s,true,0)||!b.write_word(s,false,0)||!b.synchronize(){return Err(IrPublishError::Sync);}
        if b.read_entry(s)!=Some((0,0)){return Err(IrPublishError::Readback);}
        if !b.masked_and_owned(s){return Err(IrPublishError::Mask);}
        if b.read_entry(s)!=Some((0,0)){return Err(IrPublishError::Readback);}
        Ok(())
    }
}
#[cfg(test)]
mod ir_publication_tests {
    use super::*;
    struct Fake{words:(u64,u64),log:Vec<u8>,masked:bool,ack:bool,sync:bool,foreign_on_iec:bool,foreign_before_present:bool,lose_mask_after_clear:bool,drift_final:bool}
    impl Fake{fn new()->Self{Self{words:(0,0),log:Vec::new(),masked:true,ack:true,sync:true,foreign_on_iec:false,foreign_before_present:false,lose_mask_after_clear:false,drift_final:false}}}
    impl IrTableAccess for Fake{
        fn masked_and_owned(&mut self,_:u16)->bool{if self.foreign_before_present && self.log.as_slice()==[1,2,4]{self.words.1^=1;}if self.drift_final && (self.log.as_slice()==[1,2,4,3,4,5] || self.log.as_slice()==[2,4,5,1,2,4]){self.words.1^=1;}self.masked && !(self.lose_mask_after_clear && self.log.as_slice()==[2,4])}
        fn read_entry(&mut self,_:u16)->Option<(u64,u64)>{Some(self.words)}
        fn write_word(&mut self,_:u16,high:bool,v:u64)->bool{
            if high{self.words.1=v;self.log.push(1)}else{self.words.0=v;self.log.push(if v&1!=0{3}else{2})}true
        }
        fn synchronize(&mut self)->bool{self.log.push(4);self.sync}
        fn invalidate_iec(&mut self)->bool{self.log.push(5);if self.foreign_on_iec{self.words.1^=1;}self.ack}
    }
    fn plan()->Irte{Irte::new(0x20,0x50,1,0x20,0x50,&[1]).unwrap()}
    #[test]fn present_last_absent_first_and_reuse(){
        let mut p=IrPublication::new(1,2).unwrap();let mut b=Fake::new();
        assert_eq!(p.publish(plan(),&mut b),Ok(()));assert_eq!(b.log,[1,2,4,3,4,5]);
        b.log.clear();assert_eq!(p.revoke(&mut b),Ok(()));assert_eq!(b.log,[2,4,5,1,2,4]);
        assert_eq!(b.words,(0,0));assert_eq!(p.publish(plan(),&mut b),Ok(()));
    }
    #[test]fn final_ownership_observation_cannot_hide_entry_drift(){
        let mut p=IrPublication::new(1,2).unwrap();let mut b=Fake::new();
        b.drift_final=true;assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::Readback));
        assert_eq!(p.revoke(&mut b),Err(IrPublishError::State));
        let mut p=IrPublication::new(1,2).unwrap();let mut b=Fake::new();
        p.publish(plan(),&mut b).unwrap();b.log.clear();b.drift_final=true;
        assert_eq!(p.revoke(&mut b),Err(IrPublishError::Readback));
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn failure_quarantines_even_after_late_ack(){
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();b.ack=false;
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::Invalidate));b.ack=true;
        assert_eq!(p.revoke(&mut b),Err(IrPublishError::State));assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn reject_foreign_entry_and_unmasked_endpoint(){
        for masked in [false,true]{
            let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();b.masked=masked;b.words=(1,0);
            assert_eq!(p.publish(plan(),&mut b),Err(if masked{IrPublishError::Readback}else{IrPublishError::Mask}));
            assert!(b.log.is_empty());
        }
    }
    #[test]fn revoke_lost_mask_prevents_iec_and_reuse(){
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();
        p.publish(plan(),&mut b).unwrap();b.log.clear();b.lose_mask_after_clear=true;
        assert_eq!(p.revoke(&mut b),Err(IrPublishError::Mask));
        assert_eq!(b.log,[2,4]);assert_eq!(b.words.0&1,0);
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn foreign_absent_entry_is_not_published(){
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();
        b.foreign_before_present=true;
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::Readback));
        assert_eq!(b.log,[1,2,4]);assert_eq!(b.words.0&1,0);
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn foreign_entry_after_iec_is_not_erased_or_reused(){
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();
        p.publish(plan(),&mut b).unwrap();b.log.clear();b.foreign_on_iec=true;
        assert_eq!(p.revoke(&mut b),Err(IrPublishError::Readback));
        assert_eq!(b.log,[2,4,5]);assert_ne!(b.words,(0,0));
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn revoke_timeout_does_not_scrub_or_reuse(){
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();p.publish(plan(),&mut b).unwrap();
        b.ack=false;b.log.clear();assert_eq!(p.revoke(&mut b),Err(IrPublishError::Invalidate));
        assert_eq!(b.log,[2,4,5]);assert_ne!(b.words,(0,0));
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
    #[test]fn bounds_and_sync_failure(){
        assert!(IrPublication::new(2,2).is_none());assert!(IrPublication::new(0,3).is_none());
        let mut p=IrPublication::new(0,2).unwrap();let mut b=Fake::new();b.sync=false;
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::Sync));assert_eq!(b.words.0&1,0);
        assert_eq!(p.publish(plan(),&mut b),Err(IrPublishError::State));
    }
}

// G05A.6d.11 — Intel VT-d IRTA, SIRTP, IRTPS, IRE and CFIS.
// Fixed 4 KiB (256 IRTEs) xAPIC table, EIME=0, all entries absent.
// The backend is a sole-owner register interface, not a live guest path.
// Never enable a route here. IEC callback must prove real completion.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[allow(dead_code)]
pub(crate) enum IrEnableError { Address, Profile, State, Memory, Readback, Invalidate, Timeout }
#[allow(dead_code)]
pub(crate) struct IrActivation { attempted:bool, active:bool }
#[allow(dead_code)]
impl IrActivation {
    pub(crate) const fn new()->Self{Self{attempted:false,active:false}}
    pub(crate) fn active(&self)->bool{self.active}
    pub(crate) fn enable(&mut self,r:&mut impl crate::vtd_root::Registers,
        root:u64,queue:u64,table:u64,budget:u32,
        mut pinned_absent_and_masked:impl FnMut()->bool,
        mut invalidate:impl FnMut(&mut dyn crate::vtd_root::Registers)->bool)
        ->Result<(),IrEnableError>{
        const GSTS:usize=0x1c;const GCMD:usize=0x18;const IRTA:usize=0xb8;
        const TE:u32=1<<31;const RTPS:u32=1<<30;const QIE:u32=1<<26;
        const IRE:u32=1<<25;const SIRTP:u32=1<<24;const CFIS:u32=1<<23;
        if self.attempted{return Err(IrEnableError::State);}self.attempted=true;
        if [root,queue,table].iter().any(|&p|p&4095!=0 || !(0x100000..0x200000).contains(&p)) ||
            root==queue || root==table || queue==table{return Err(IrEnableError::Address);}
        if !(1..=1_000_000).contains(&budget){return Err(IrEnableError::State);}
        let ver=r.read32(0);let cap=r.read64(8);let ecap=r.read64(16);
        let caps=crate::vtd::decode(crate::vtd::Registers{version:ver,cap,ecap,status:RTPS})
            .map_err(|_|IrEnableError::Profile)?;
        if !caps.queued_invalidation || !caps.interrupt_remapping{return Err(IrEnableError::Profile);}
        let before=r.read32(GSTS);
        // Require TE and QI already active; permit initial compatibility
        // status only. Do not adopt a foreign IRTA or prior acknowledgement.
        if before&!CFIS!=TE|RTPS|QIE || r.read64(0x20)!=root ||
            r.read64(0x90)!=queue || r.read64(0xb8)!=0 || r.read32(0x34)!=0 {
            return Err(IrEnableError::State);
        }
        if !pinned_absent_and_masked(){return Err(IrEnableError::Memory);}
        let address=table|7; // 2^(7+1) entries, EIME clear.
        r.write64(IRTA,address);
        if r.read64(IRTA)!=address || r.read32(GSTS)!=before{return Err(IrEnableError::Readback);}
        if r.read64(0x20)!=root || r.read64(0x90)!=queue || r.read32(0x34)!=0 ||
            !pinned_absent_and_masked(){return Err(IrEnableError::State);}
        // Preserve compatibility enable if already set during pointer setup.
        r.write32(GCMD,TE|QIE|(before&CFIS)|SIRTP);
        let mut ack=false;
        for _ in 0..budget{
            let s=r.read32(GSTS);
            if r.read32(0x34)!=0 || r.read64(0x20)!=root || r.read64(0x90)!=queue ||
                r.read64(IRTA)!=address{return Err(IrEnableError::State);}
            if s==before|SIRTP{ack=true;break;}
            if s!=before{return Err(IrEnableError::State);}
            core::hint::spin_loop();
        }
        if !ack{return Err(IrEnableError::Timeout);}
        if r.read64(IRTA)!=address || !pinned_absent_and_masked(){return Err(IrEnableError::Readback);}
        if !invalidate(r){return Err(IrEnableError::Invalidate);}
        if r.read32(GSTS)!=before|SIRTP || r.read64(IRTA)!=address ||
            r.read64(0x20)!=root || r.read64(0x90)!=queue || r.read32(0x34)!=0 ||
            !pinned_absent_and_masked(){return Err(IrEnableError::State);}
        // Enable remapping and explicitly clear compatibility format.
        r.write32(GCMD,TE|QIE|IRE);
        let final_state=TE|RTPS|QIE|SIRTP|IRE;
        for _ in 0..budget{
            let s=r.read32(GSTS);
            if r.read32(0x34)!=0 || r.read64(0x20)!=root || r.read64(0x90)!=queue ||
                r.read64(IRTA)!=address{return Err(IrEnableError::State);}
            if s==final_state{
                if r.read64(IRTA)!=address || r.read64(0x20)!=root ||
                    r.read64(0x90)!=queue || !pinned_absent_and_masked(){return Err(IrEnableError::Readback);}
                self.active=true;return Ok(());
            }
            if s&!(CFIS|IRE)!=TE|RTPS|QIE|SIRTP{return Err(IrEnableError::State);}
            core::hint::spin_loop();
        }
        Err(IrEnableError::Timeout)
    }
}
#[cfg(test)]
mod irta_activation_tests{
    use super::*;
    use crate::vtd_root::Registers;
    const BASE:u32=(1<<31)|(1<<30)|(1<<26);
    struct Fake{status:u32,irta:u64,ecap:u64,ack:bool,cmds:Vec<u32>,fault_on_ack:bool}
    impl Fake{fn new()->Self{Self{status:BASE|(1<<23),irta:0,ecap:(0xf<<8)|10,ack:true,cmds:Vec::new(),fault_on_ack:false}}}
    impl Registers for Fake{
        fn read32(&mut self,o:usize)->u32{match o{0=>0x10,0x1c=>self.status,0x34=>if self.fault_on_ack && !self.cmds.is_empty(){16}else{0},_=>panic!()}}
        fn read64(&mut self,o:usize)->u64{match o{8=>2|(6<<8)|(47<<16)|(0x22<<24)|(3<<40),
            16=>self.ecap,0x20=>0x110000,0x90=>0x120000,0xb8=>self.irta,_=>panic!()}}
        fn write32(&mut self,o:usize,v:u32){assert_eq!(o,0x18);self.cmds.push(v);
            if self.ack{self.status=BASE|(1<<24)|(v&((1<<25)|(1<<23)));}}
        fn write64(&mut self,o:usize,v:u64){assert_eq!(o,0xb8);self.irta=v;}
    }
    #[test]fn exact_pointer_and_compatibility_disabled(){
        let mut a=IrActivation::new();let mut b=Fake::new();let mut calls=0;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,||true,|_|{calls+=1;true}),Ok(()));
        assert_eq!(calls,1);assert!(a.active());assert_eq!(b.irta,0x130007);
        assert_eq!(b.cmds,[(1<<31)|(1<<26)|(1<<23)|(1<<24),(1<<31)|(1<<26)|(1<<25)]);
        assert_eq!(b.status,BASE|(1<<24)|(1<<25));
    }
    #[test]fn lost_ownership_after_pointer_write_never_issues_command(){
        let mut a=IrActivation::new();let mut b=Fake::new();let mut checks=0;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,
            ||{checks+=1;checks==1},|_|panic!()),Err(IrEnableError::State));
        assert_eq!(b.irta,0x130007);assert!(b.cmds.is_empty());assert!(!a.active());
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,
            ||true,|_|true),Err(IrEnableError::State));
    }
    #[test]fn pointer_ack_with_fault_never_invalidates_or_enables(){
        let mut a=IrActivation::new();let mut b=Fake::new();b.fault_on_ack=true;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,||true,|_|panic!()),Err(IrEnableError::State));
        assert_eq!(b.cmds.len(),1);assert!(!a.active());
    }
    #[test]fn invalidation_failure_never_enables_and_never_retries(){
        let mut a=IrActivation::new();let mut b=Fake::new();
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,||true,|_|false),Err(IrEnableError::Invalidate));
        assert_eq!(b.cmds.len(),1);assert!(!a.active());
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,4,||true,|_|true),Err(IrEnableError::State));
    }
    #[test]fn missing_capability_or_foreign_state_no_write(){
        for n in 0..3{let mut a=IrActivation::new();let mut b=Fake::new();match n{0=>b.ecap&=!8,1=>b.irta=0x140007,_=>b.status|=1<<25}
            assert!(a.enable(&mut b,0x110000,0x120000,0x130000,4,||true,|_|panic!()).is_err());
            assert!(b.cmds.is_empty());}
    }
    #[test]fn timeout_and_overlapping_table_fail_closed(){
        let mut a=IrActivation::new();let mut b=Fake::new();b.ack=false;
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x130000,2,||true,|_|panic!()),Err(IrEnableError::Timeout));
        let mut a=IrActivation::new();let mut b=Fake::new();
        assert_eq!(a.enable(&mut b,0x110000,0x120000,0x120000,2,||true,|_|panic!()),Err(IrEnableError::Address));
        assert!(b.cmds.is_empty());
    }
}
