//! Bounded segment-zero PCI topology and BME snapshot checks.
//! Diagnostic only: no aliases, ACS, ARI, hotplug or requester authorization.
use crate::pci;
const MAX_FUNCTIONS:usize=128;
const MAX_BUSES:usize=32;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Bdf {pub bus:u8,pub device:u8,pub function:u8}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Node {pub bdf:Bdf,pub info:pci::Function,pub bridge:Option<(u8,u8)>}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error {Invalid,Capacity,Ambiguous,Missing}
#[derive(Debug)]
pub(crate) struct Topology {
    pub nodes:[Option<Node>;MAX_FUNCTIONS],
    parents:[Option<Bdf>;256],
    limits:[u8;256],
    pub count:usize,pub buses:usize,
}
pub(crate) fn address(bdf:Bdf,offset:u8)->Option<u32>{
    pci::address(bdf.device,bdf.function,offset).map(|a|a|(u32::from(bdf.bus)<<16))
}
impl Topology {
    pub(crate) fn scan(mut read:impl FnMut(u32)->u32)->Result<Self,Error>{
        let mut t=Self{nodes:[None;MAX_FUNCTIONS],parents:[None;256],limits:[0;256],count:0,buses:1};
        t.limits[0]=255;
        let mut queue=[0u8;MAX_BUSES];let mut head=0;
        while head<t.buses {
            let bus=queue[head];head+=1;
            // Direct siblings must not claim overlapping subordinate windows.
            let mut ranges=[None::<(u8,u8)>;MAX_FUNCTIONS];let mut nr=0;
            for device in 0..32 {for function in 0..8 {
                let bdf=Bdf{bus,device,function};
                let mut reg=|offset|read(address(bdf,offset).unwrap());
                let id=reg(0);
                if id as u16==0xffff {continue;}
                if id as u16==0{return Err(Error::Invalid);}
                let command=reg(4) as u16;let class=(reg(8)>>16) as u16;let header=(reg(12)>>16) as u8;
                let typ=header&0x7f;
                if typ>1 || (typ==1)!=(class==0x0604){return Err(Error::Invalid);}
                if t.count==MAX_FUNCTIONS{return Err(Error::Capacity);}
                let bridge=if typ==1 {
                    let v=reg(0x18);
                    let primary=v as u8;let secondary=(v>>8) as u8;let subordinate=(v>>16) as u8;
                    if primary!=bus || secondary==0 || secondary<=bus || secondary>subordinate ||
                       subordinate>t.limits[usize::from(bus)] {return Err(Error::Invalid);}
                    if t.parents[usize::from(secondary)].is_some() ||
                        ranges[..nr].iter().flatten().any(|&(a,b)|a<=subordinate && secondary<=b) {
                        return Err(Error::Ambiguous);
                    }
                    if t.buses==MAX_BUSES{return Err(Error::Capacity);}
                    ranges[nr]=Some((secondary,subordinate));nr+=1;
                    t.parents[usize::from(secondary)]=Some(bdf);
                    t.limits[usize::from(secondary)]=subordinate;
                    queue[t.buses]=secondary;t.buses+=1;
                    Some((secondary,subordinate))
                }else{None};
                t.nodes[t.count]=Some(Node{bdf,info:pci::Function{device,function,vendor:id as u16,
                    product:(id>>16) as u16,command,header,class},bridge});
                t.count+=1;
            }}
        }
        Ok(t)
    }
    /// Independently enumerate the same bounded topology after clearing BME.
    /// No new, removed or changed function may be admitted. This is snapshot
    /// evidence, not proof of transaction drain, alias coverage or permanence.
    pub(crate) fn verify_disabled(&self, read:impl FnMut(u32)->u32)->Result<(),Error>{
        let current=Self::scan(read)?;
        if self.count!=current.count || self.buses!=current.buses ||
           self.parents!=current.parents || self.limits!=current.limits{
            return Err(Error::Ambiguous);
        }
        for (old,new) in self.nodes[..self.count].iter().zip(&current.nodes[..current.count]){
            let mut expected=old.ok_or(Error::Invalid)?;
            expected.info.command &= !4;
            if *new!=Some(expected){return Err(Error::Invalid);}
        }
        Ok(())
    }
    pub(crate) fn find(&self,bdf:Bdf)->Option<usize>{
        self.nodes.iter().position(|n|n.is_some_and(|x|x.bdf==bdf))
    }
    pub(crate) fn resolve(&self,start:u8,path:&[(u8,u8)])->Result<usize,Error>{
        if path.is_empty() || path.len()>16{return Err(Error::Invalid);}
        let mut bus=start;
        for (i,&(device,function)) in path.iter().enumerate(){
            let index=self.find(Bdf{bus,device,function}).ok_or(Error::Missing)?;
            if i+1==path.len(){return Ok(index);}
            bus=self.nodes[index].unwrap().bridge.ok_or(Error::Invalid)?.0;
        }
        Err(Error::Invalid)
    }
    pub(crate) fn descendant(&self,index:usize,bridge:Bdf)->bool{
        let Some(node)=self.nodes.get(index).copied().flatten()else{return false;};
        let mut bus=node.bdf.bus;
        for _ in 0..MAX_BUSES {
            let Some(parent)=self.parents[usize::from(bus)]else{return false;};
            if parent==bridge{return true;}
            bus=parent.bus;
        }
        false
    }
}

/// Clear only PCI Command.BME using a 16-bit write (never write W1C Status).
/// Caller owns the configuration latch and excludes concurrent writers.
/// Snapshot evidence only: does not prove outstanding transactions drained.
pub(crate) fn disable_bus_master(
    node: Node, mut read: impl FnMut(u32)->u32,
    mut write_command: impl FnMut(u32,u16),
)->Result<bool,Error>{
    let id_addr=address(node.bdf,0).ok_or(Error::Invalid)?;
    let cmd_addr=address(node.bdf,4).ok_or(Error::Invalid)?;
    let id=u32::from(node.info.vendor)|(u32::from(node.info.product)<<16);
    if read(id_addr)!=id{return Err(Error::Missing);}
    let before=read(cmd_addr) as u16;
    if before==u16::MAX{return Err(Error::Invalid);}
    let target=before & !4;
    if before!=target{write_command(cmd_addr,target);}
    if read(id_addr)!=id || read(cmd_addr) as u16!=target{return Err(Error::Invalid);}
    Ok(before!=target)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture(a:u32)->u32{
        let b=(a>>16) as u8;let d=((a>>11)&31) as u8;let f=((a>>8)&7) as u8;
        if f!=0{return u32::MAX;}
        let bridge=match (b,d){(0,1)=>Some(0x00030200),(2,2)=>Some(0x00030302),_=>None};
        if bridge.is_none() && (b,d)!=(3,4) && (b,d)!=(0,5){return u32::MAX;}
        match a&255{0=>0x12348086,4=>4,8=>if bridge.is_some(){0x06040000}else{0x02000000},
            12=>if bridge.is_some(){0x00010000}else{0},0x18=>bridge.unwrap(),_=>panic!()}
    }
    #[test]fn nested_bridge_resolution(){
        let t=Topology::scan(fixture).unwrap();assert_eq!((t.buses,t.count),(3,4));
        let i=t.resolve(0,&[(1,0),(2,0),(4,0)]).unwrap();
        assert_eq!(t.nodes[i].unwrap().bdf,Bdf{bus:3,device:4,function:0});
        assert!(t.descendant(i,Bdf{bus:0,device:1,function:0}));
        assert!(t.descendant(i,Bdf{bus:2,device:2,function:0}));
        assert!(!t.descendant(i,Bdf{bus:0,device:5,function:0}));
        assert_eq!(t.resolve(0,&[(5,0),(4,0)]),Err(Error::Invalid));
        assert_eq!(t.resolve(0,&[(6,0)]),Err(Error::Missing));
    }
    #[test]fn invalid_bus_windows(){
        for value in [0x00030201,0x00030000,0x00020300,0x00000100] {
            assert!(Topology::scan(|a|if a==0x80000818{value}else{fixture(a)}).is_err());
        }
    }
    #[test]fn overlap_and_capacity(){
        let x=Topology::scan(|a|if a&0xffffff00==0x80003000{
            match a&255{0=>0x12348086,4=>0,8=>0x06040000,12=>0x10000,0x18=>0x00040300,_=>0}
        }else{fixture(a)});
        assert!(matches!(x,Err(Error::Ambiguous)));
        assert!(matches!(Topology::scan(|a|match a&255{0=>0x12348086,_=>0}),Err(Error::Capacity)));
    }
    #[test]fn bus_master_clear_preserves_other_bits(){
        use core::cell::Cell;
        let t=Topology::scan(fixture).unwrap();
        let node=t.nodes[0].unwrap();
        let command=Cell::new(0x107u16);
        let writes=Cell::new(0);
        let read=|a|if a&255==0{0x12348086}else{0xabcd0000|u32::from(command.get())};
        let write=|a,v|{assert_eq!(a&255,4);writes.set(writes.get()+1);command.set(v);};
        assert_eq!(disable_bus_master(node,read,write),Ok(true));
        assert_eq!(command.get(),0x103);
        assert_eq!(disable_bus_master(node,read,write),Ok(false));
        assert_eq!(writes.get(),1);
    }
    #[test]fn bus_master_stuck_or_missing_rejected(){
        let node=Topology::scan(fixture).unwrap().nodes[0].unwrap();
        assert_eq!(disable_bus_master(node,fixture,|_,_|{}),Err(Error::Invalid));
        assert_eq!(disable_bus_master(node,|_|u32::MAX,|_,_|panic!()),Err(Error::Missing));
    }
    fn disabled_fixture(a:u32)->u32{
        let v=fixture(a);
        if a&255==4 && v!=u32::MAX{v & !4}else{v}
    }
    #[test]fn disabled_snapshot_requires_all_functions(){
        let t=Topology::scan(fixture).unwrap();
        assert_eq!(t.verify_disabled(disabled_fixture),Ok(()));
        // A downstream device re-enables BME after its individual readback.
        assert_eq!(t.verify_disabled(|a|if a==0x80032004{4}else{disabled_fixture(a)}),Err(Error::Invalid));
        assert!(t.verify_disabled(|a|if a&0xffffff00==0x80032000{u32::MAX}else{disabled_fixture(a)}).is_err());
    }
    #[test]fn disabled_snapshot_rejects_replacement_and_new_device(){
        let t=Topology::scan(fixture).unwrap();
        assert!(t.verify_disabled(|a|if a==0x80032000{0x56788086}else{disabled_fixture(a)}).is_err());
        assert!(t.verify_disabled(|a|if a&0xffffff00==0x80003000{
            match a&255{0=>0x12348086,4=>0,8=>0x02000000,12=>0,_=>panic!()}
        }else{disabled_fixture(a)}).is_err());
    }
    #[test]fn disabled_snapshot_rejects_bridge_and_command_changes(){
        let t=Topology::scan(fixture).unwrap();
        assert!(t.verify_disabled(|a|if a==0x80000818{0x00040200}else{disabled_fixture(a)}).is_err());
        assert!(t.verify_disabled(|a|if a==0x80032004{2}else{disabled_fixture(a)}).is_err());
    }
    #[test]fn bdf_address(){
        assert_eq!(address(Bdf{bus:3,device:4,function:7},252),Some(0x800327fc));
        assert_eq!(address(Bdf{bus:3,device:32,function:0},0),None);
    }
}
