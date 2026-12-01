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
#[cfg(test)]
mod tests{
    use super::*;
    fn pages()->[u64;6]{[0x110000,0x120000,0x130000,0x140000,0x150000,0x160000]}
    fn dual_pages()->[u64;10]{[0x110000,0x111000,0x112000,0x113000,0x114000,0x115000,
        0x116000,0x117000,0x118000,0x119000]}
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
