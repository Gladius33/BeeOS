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
#[cfg(test)]
mod tests{
    use super::*;
    fn pages()->[u64;6]{[0x110000,0x120000,0x130000,0x140000,0x150000,0x160000]}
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
