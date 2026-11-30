//! Bounded BSP-only domain lifecycle. Trusted kernel provisions physical ranges.
//! No allocator/monitor/SMP integration or arbitrary service loading.
const PAGE: u64 = 4096;
const START: u64 = 0x200000;
const END: u64 = START + PAGE;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout { pub(crate) root: u64, pub(crate) data: u64 }
impl Layout {
    fn spans(self) -> Option<[(u64,u64);2]> {
        if self.root == 0 || self.data == 0 || self.root % PAGE != 0 || self.data % PAGE != 0 { return None; }
        let a = (self.root,self.root.checked_add(5*PAGE)?);
        let b = (self.data,self.data.checked_add(2*PAGE)?);
        if a.0 < b.1 && b.0 < a.1 { return None; }
        Some([a,b])
    }
}
#[derive(Clone, Copy)]
struct Entry { generation: u32, layout: Option<Layout>, quarantined: bool }
const EMPTY: Entry = Entry { generation: 1, layout: None, quarantined: false };
pub(crate) struct Domains { slots: [Entry;2], active: Option<usize> }
impl Domains {
    pub(crate) const fn new() -> Self { Self { slots: [EMPTY;2], active: None } }
    fn token(&self,i:usize)->u64 { (u64::from(self.slots[i].generation)<<32) | (i as u64+1) }
    pub(crate) fn provision(&mut self, layout: Layout) -> Option<u64> {
        if self.active.is_some() { return None; }
        let spans=layout.spans()?;
        for e in &self.slots {
            if let Some(other)=e.layout {
                for (a,b) in spans {
                    for (x,y) in other.spans()? {
                        if a<y && x<b { return None; }
                    }
                }
            }
        }
        let i=self.slots.iter().position(|e| !e.quarantined && e.layout.is_none())?;
        self.slots[i].layout=Some(layout);
        Some(self.token(i))
    }
    pub(crate) fn activate(&mut self,root:u64)->Option<u64> {
        if self.active.is_some() { return None; }
        let i=self.slots.iter().position(|e| !e.quarantined && e.layout.is_some_and(|l| l.root==root))?;
        self.active=Some(i);
        Some(self.token(i))
    }
    pub(crate) fn deactivate(&mut self,root:u64)->bool {
        let Some(i)=self.active else { return false; };
        if !self.slots[i].layout.is_some_and(|l| l.root==root) { return false; }
        self.active=None; true
    }
    // A caller cannot select its namespace. Root is read from CR3 by the
    // supervisor entry stub. Only the single read capability is implemented.
    pub(crate) fn authorize_read(&self,root:u64,cap:u64,ptr:u64,len:u64)->i64 {
        let Some(i)=self.active else { return -2; };
        if self.slots[i].quarantined || !self.slots[i].layout.is_some_and(|l| l.root==root) || cap!=self.token(i) { return -2; }
        if len==0 || ptr<START || ptr>=END || !ptr.checked_add(len).is_some_and(|end|end<=END) { return -1; }
        0
    }
    // Caller must already be on the base CR3 with no AP or untrusted DMA
    // active. Failed scrub or generation exhaustion permanently quarantines.
    pub(crate) fn release(&mut self,cap:u64,scrub:impl FnOnce(Layout)->bool)->bool {
        if self.active.is_some() { return false; }
        let Some(i)=(0..self.slots.len()).find(|&i| self.token(i)==cap) else { return false; };
        let e=&mut self.slots[i];
        if e.quarantined { return false; }
        let Some(layout)=e.layout else { return false; };
        if !scrub(layout) { e.quarantined=true; return false; }
        if let Some(next)=e.generation.checked_add(1) { e.generation=next; e.layout=None; }
        else { e.quarantined=true; }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const A:Layout=Layout{root:0x100000,data:0x110000};
    const B:Layout=Layout{root:0x120000,data:0x130000};
    #[test] fn namespace_and_root_authentication() {
        let mut d=Domains::new(); let a=d.provision(A).unwrap(); let b=d.provision(B).unwrap();
        assert_eq!(d.authorize_read(A.root,a,START,8),-2);
        assert_eq!(d.activate(A.root),Some(a)); assert_eq!(d.activate(B.root),None);
        assert_eq!(d.authorize_read(A.root,b,START,8),-2);
        assert_eq!(d.authorize_read(B.root,a,START,8),-2);
        assert_eq!(d.authorize_read(A.root,a,START,8),0);
        assert!(!d.deactivate(B.root)); assert!(d.deactivate(A.root));
        assert_eq!(d.activate(B.root),Some(b));
    }
    #[test] fn bounds_overflow_and_empty() {
        let mut d=Domains::new(); let a=d.provision(A).unwrap(); d.activate(A.root);
        for (p,n) in [(START,0),(START-1,1),(END,1),(END-1,2),(START,u64::MAX),(u64::MAX,8)] {
            assert_eq!(d.authorize_read(A.root,a,p,n),-1);
        }
        assert_eq!(d.authorize_read(A.root,a,END-1,1),0);
        assert_eq!(d.authorize_read(A.root,a,START,PAGE),0);
    }
    #[test] fn physical_overlap_alignment_and_capacity() {
        let mut d=Domains::new(); d.provision(A).unwrap();
        for l in [Layout{root:A.root+PAGE,data:B.data},Layout{root:B.root,data:A.data},
                  Layout{root:B.root,data:B.root+PAGE},Layout{root:1,data:B.data},
                  Layout{root:u64::MAX&!4095,data:B.data}] { assert_eq!(d.provision(l),None); }
        d.provision(B).unwrap(); assert_eq!(d.provision(Layout{root:0x140000,data:0x150000}),None);
    }
    #[test] fn release_reuse_rejects_stale_and_active() {
        let mut d=Domains::new(); let a=d.provision(A).unwrap(); d.activate(A.root);
        assert!(!d.release(a, |_| panic!("active scrub"))); assert!(d.deactivate(A.root));
        assert!(d.release(a,|l|l==A)); let next=d.provision(A).unwrap(); assert_ne!(a,next);
        d.activate(A.root); assert_eq!(d.authorize_read(A.root,a,START,8),-2);
        assert_eq!(d.authorize_read(A.root,next,START,8),0);
    }
    #[test] fn failed_scrub_quarantines_physical_ranges() {
        let mut d=Domains::new(); let a=d.provision(A).unwrap(); assert!(!d.release(a, |_|false));
        assert_eq!(d.activate(A.root),None); assert_eq!(d.provision(A),None);
        assert!(d.provision(B).is_some());
    }
    #[test] fn generation_exhaustion_never_reuses() {
        let mut d=Domains::new(); d.slots[0].generation=u32::MAX;
        let a=d.provision(A).unwrap(); assert!(d.release(a, |_|true));
        assert_eq!(d.activate(A.root),None); assert_eq!(d.provision(A),None);
    }
}
