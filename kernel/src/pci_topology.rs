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
        self.verify_edu_mask(0,read)
    }
    /// Exact dual fixture only. All other nodes must remain BME clear.
    pub(crate) fn verify_edu_mask(&self,mask:u8,read:impl FnMut(u32)->u32)->Result<(),Error>{
        if mask&!3!=0{return Err(Error::Invalid);}
        let current=Self::scan(read)?;
        if self.count!=current.count || self.buses!=current.buses ||
           self.parents!=current.parents || self.limits!=current.limits{
            return Err(Error::Ambiguous);
        }
        let mut verified_mask=0u8;
        for (old,new) in self.nodes[..self.count].iter().zip(&current.nodes[..current.count]){
            let mut expected=old.ok_or(Error::Invalid)?;
            expected.info.command &= !4;
            let d=match expected.bdf{
                Bdf{bus:0,device:4,function:0}=>Some(0),
                Bdf{bus:0,device:5,function:0}=>Some(1),
                _=>None,
            };
            if d.is_some_and(|i|mask&(1<<i)!=0){
                if expected.info.vendor!=0x1234 || expected.info.product!=0x11e8 || expected.bridge.is_some(){
                    return Err(Error::Invalid);
                }
                expected.info.command|=4;
                verified_mask|=1<<d.unwrap();
            }
            if *new!=Some(expected){return Err(Error::Invalid);}
        }
        if verified_mask!=mask{return Err(Error::Missing);}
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
    if before!=target{
        if read(id_addr)!=id{return Err(Error::Missing);}
        if read(cmd_addr) as u16!=before{return Err(Error::Invalid);}
        write_command(cmd_addr,target);
    }
    if read(id_addr)!=id || read(cmd_addr) as u16!=target{return Err(Error::Invalid);}
    Ok(before!=target)
}
/// Narrow EDU BAR0 witness for the separately linked Q35 fixture only.
/// The caller must additionally verify the entire 1 MiB aperture is outside
/// usable RAM and map only the first 4 KiB via a private UC window.
pub(crate) fn edu_bar(node:Node,mut read:impl FnMut(u32)->u32)->Result<u64,Error>{
    edu_bar_at(node,4,&mut read)
}
fn edu_bar_at(node:Node,slot:u8,mut read:impl FnMut(u32)->u32)->Result<u64,Error>{
    if !matches!(slot,4|5) || node.bdf!=(Bdf{bus:0,device:slot,function:0}) || node.bridge.is_some() ||
       node.info.vendor!=0x1234 || node.info.product!=0x11e8 || node.info.header&0x7f!=0{
        return Err(Error::Invalid);
    }
    let id=address(node.bdf,0).ok_or(Error::Invalid)?;
    let cmd=address(node.bdf,4).ok_or(Error::Invalid)?;
    let bar=address(node.bdf,0x10).ok_or(Error::Invalid)?;
    if read(id)!=0x11e81234{return Err(Error::Missing);}
    let command=read(cmd) as u16;
    if command!=node.info.command&!4 || command&2==0 || command==u16::MAX{
        return Err(Error::Invalid);
    }
    let raw=read(bar);
    // EDU has one 32-bit non-prefetchable memory BAR of fixed 1 MiB size.
    if raw&0x000fffff!=0 || !(0xc0000000..=0xfeb00000).contains(&raw){
        return Err(Error::Invalid);
    }
    if read(id)!=0x11e81234 || read(cmd) as u16!=command || read(bar)!=raw{
        return Err(Error::Invalid);
    }
    Ok(u64::from(raw))
}
/// Read-only, fixed two-requester laboratory BAR witness. The caller must
/// prove the immutable dual fixture identity and exclude both apertures
/// from usable RAM before any MMIO. No bus mastering is enabled here.
#[allow(dead_code)]
pub(crate) fn dual_edu_bars(topology:&Topology,mut read:impl FnMut(u32)->u32)->Result<[u64;2],Error>{
    topology.verify_disabled(&mut read)?;
    let a=topology.nodes[topology.find(Bdf{bus:0,device:4,function:0}).ok_or(Error::Missing)?].ok_or(Error::Missing)?;
    let b=topology.nodes[topology.find(Bdf{bus:0,device:5,function:0}).ok_or(Error::Missing)?].ok_or(Error::Missing)?;
    let first=edu_bar_at(a,4,&mut read)?;
    let second=edu_bar_at(b,5,&mut read)?;
    if first==second{return Err(Error::Ambiguous);}
    // The aligned fixed 1 MiB apertures cannot partially overlap.
    // Recheck the complete inventory and both addresses after reading them.
    topology.verify_disabled(&mut read)?;
    if edu_bar_at(a,4,&mut read)?!=first || edu_bar_at(b,5,&mut read)?!=second{
        return Err(Error::Invalid);
    }
    Ok([first,second])
}
/// Enable only EDU BME for the bounded fixture experiment; never use as a
/// general device assignment API. Caller owns the latch, verified the BAR
/// aperture and dedicated pages, and MUST disable/read back BME on exit.
pub(crate) fn enable_edu_bus_master(node:Node,expected_bar:u64,
    mut read:impl FnMut(u32)->u32,mut write_command:impl FnMut(u32,u16))->Result<(),Error>{
    enable_edu_at(node,4,expected_bar,&mut read,&mut write_command)
}
/// Enable only one of the two exact laboratory endpoints, and only after
/// both BARs and the full disabled topology have been revalidated.
pub(crate) fn enable_dual_edu_bus_master(topology:&Topology,index:usize,bars:[u64;2],
    mut read:impl FnMut(u32)->u32,mut write_command:impl FnMut(u32,u16))->Result<(),Error>{
    if index>=2 || dual_edu_bars(topology,&mut read)?!=bars{return Err(Error::Invalid);}
    let slot=4+index as u8;
    let node=topology.nodes[topology.find(Bdf{bus:0,device:slot,function:0}).ok_or(Error::Missing)?].ok_or(Error::Missing)?;
    enable_edu_at(node,slot,bars[index],&mut read,&mut write_command)
}
/// Pair activation is limited to the exact dual fixture. The caller must
/// always disable both endpoints on exit, including partial enable failure.
pub(crate) fn enable_dual_pair(topology:&Topology,bars:[u64;2],
    mut read:impl FnMut(u32)->u32,mut write:impl FnMut(u32,u16))->Result<(),Error>{
    if dual_edu_bars(topology,&mut read)?!=bars{return Err(Error::Invalid);}
    for d in 0..2{
        let slot=4+d as u8;
        let node=topology.nodes[topology.find(Bdf{bus:0,device:slot,function:0}).ok_or(Error::Missing)?].ok_or(Error::Missing)?;
        enable_edu_at(node,slot,bars[d],&mut read,&mut write)?;
    }
    verify_dual_pair(topology,bars,read)
}
pub(crate) fn verify_dual_pair(topology:&Topology,bars:[u64;2],
    mut read:impl FnMut(u32)->u32)->Result<(),Error>{
    topology.verify_edu_mask(3,&mut read)?;
    for d in 0..2{
        let bdf=Bdf{bus:0,device:4+d as u8,function:0};
        if topology.find(bdf).is_none() || u64::from(read(address(bdf,0x10).ok_or(Error::Invalid)?))!=bars[d]{
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
fn enable_edu_at(node:Node,slot:u8,expected_bar:u64,
    mut read:impl FnMut(u32)->u32,mut write_command:impl FnMut(u32,u16))->Result<(),Error>{
    if edu_bar_at(node,slot,&mut read)?!=expected_bar{return Err(Error::Invalid);}
    let id=address(node.bdf,0).ok_or(Error::Invalid)?;
    let cmd=address(node.bdf,4).ok_or(Error::Invalid)?;
    let bar=address(node.bdf,0x10).ok_or(Error::Invalid)?;
    let target=node.info.command|4;
    if read(id)!=0x11e81234 || read(cmd) as u16!=node.info.command&!4 ||
        u64::from(read(bar))!=expected_bar{return Err(Error::Invalid);}
    write_command(cmd,target);
    if read(id)!=0x11e81234 || read(cmd) as u16!=target ||
        u64::from(read(bar))!=expected_bar{return Err(Error::Invalid);}
    Ok(())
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
    #[test]fn missing_requested_edu_is_not_a_valid_enabled_snapshot(){
        let t=Topology::scan(|_|u32::MAX).unwrap();
        assert_eq!(t.verify_edu_mask(0,|_|u32::MAX),Ok(()));
        for mask in 1..=3{assert_eq!(t.verify_edu_mask(mask,|_|u32::MAX),Err(Error::Missing));}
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
    #[test]fn bme_clear_refuses_identity_or_command_drift_before_write(){
        let node=edu_node();
        for identity_drift in [true,false]{
            let mut ids=0;let mut commands=0;
            let result=disable_bus_master(node,|a|match a&255{
                0=>{ids+=1;if identity_drift && ids>1{0xffffffff}else{0x11e81234}},
                4=>{commands+=1;if !identity_drift && commands>1{0x105}else{0x107}},
                _=>panic!(),
            },|_,_|panic!("must not write changed device"));
            assert_eq!(result,Err(if identity_drift{Error::Missing}else{Error::Invalid}));
        }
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
    fn edu_node()->Node{
        Node{bdf:Bdf{bus:0,device:4,function:0},bridge:None,
            info:pci::Function{device:4,function:0,vendor:0x1234,product:0x11e8,command:0x107,header:0,class:0xff}}
    }
    #[test]fn edu_enable_refuses_command_drift_after_bar_validation(){
        let mut reads=0;
        let result=enable_edu_bus_master(edu_node(),0xfeb00000,|a|match a&255{
            0=>0x11e81234,4=>{reads+=1;if reads>2{0x101}else{0x103}},
            0x10=>0xfeb00000,_=>panic!()
        },|_,_|panic!("must not enable changed requester"));
        assert_eq!(result,Err(Error::Invalid));
    }
    #[test]fn edu_bar_and_command_guard(){
        use core::cell::Cell;
        let command=Cell::new(0x103u16);
        let read=|a|match a&255{0=>0x11e81234,4=>0xabcd0000|u32::from(command.get()),0x10=>0xfeb00000,_=>panic!()};
        assert_eq!(edu_bar(edu_node(),read),Ok(0xfeb00000));
        assert_eq!(enable_edu_bus_master(edu_node(),0xfeb00000,read,|a,v|{
            assert_eq!(a&255,4);command.set(v);
        }),Ok(()));
        assert_eq!(command.get(),0x107);
        assert_eq!(disable_bus_master(edu_node(),read,|_,v|command.set(v)),Ok(true));
        assert_eq!(command.get(),0x103);
    }
    #[test]fn edu_bar_rejects_bad_apertures_and_identity_without_writes(){
        for raw in [0,0x100000,0xfed00000,0xfeb01000,0xfeb00004,0xffffffff]{
            let read=|a|match a&255{0=>0x11e81234,4=>0x103,0x10=>raw,_=>panic!()};
            assert!(enable_edu_bus_master(edu_node(),u64::from(raw),read,|_,_|panic!()).is_err());
        }
        let read=|a|match a&255{0=>0x11e81234,4=>0x107,0x10=>0xfeb00000,_=>panic!()};
        assert!(enable_edu_bus_master(edu_node(),0xfeb00000,read,|_,_|panic!()).is_err());
        let mut n=edu_node();n.bdf.device=5;
        assert!(edu_bar(n,|_|panic!()).is_err());
    }
    fn dual_bar_fixture(a:u32)->u32{
        if (a>>16)&255!=0 || (a>>8)&7!=0{return u32::MAX;}
        let slot=(a>>11)&31;
        if !matches!(slot,4|5){return u32::MAX;}
        match a&255{0=>0x11e81234,4=>0x103,8=>0x00ff0000,12=>0,
            0x10=>if slot==4{0xfea00000}else{0xfeb00000},_=>panic!()}
    }
    #[test]fn dual_bars_are_distinct_and_both_requesters_remain_disabled(){
        let t=Topology::scan(dual_bar_fixture).unwrap();
        assert_eq!(dual_edu_bars(&t,dual_bar_fixture),Ok([0xfea00000,0xfeb00000]));
        assert_eq!(dual_edu_bars(&t,|a|if a==0x80002810{0xfea00000}else{dual_bar_fixture(a)}),Err(Error::Ambiguous));
        assert!(dual_edu_bars(&t,|a|if a==0x80002804{0x107}else{dual_bar_fixture(a)}).is_err());
        assert!(dual_edu_bars(&t,|a|if a==0x80002800{0x11111234}else{dual_bar_fixture(a)}).is_err());
        assert!(dual_edu_bars(&t,|a|if a==0x80002810{0xfed00000}else{dual_bar_fixture(a)}).is_err());
    }
    #[test]fn dual_enable_changes_only_selected_command(){
        use core::cell::Cell;
        let t=Topology::scan(dual_bar_fixture).unwrap();
        let cmd=[Cell::new(0x103u16),Cell::new(0x103u16)];
        let read=|a|match a{0x80002004=>u32::from(cmd[0].get()),0x80002804=>u32::from(cmd[1].get()),_=>dual_bar_fixture(a)};
        let bars=[0xfea00000,0xfeb00000];
        assert_eq!(enable_dual_edu_bus_master(&t,1,bars,read,|a,v|{
            assert_eq!(a,0x80002804);cmd[1].set(v);
        }),Ok(()));
        assert_eq!((cmd[0].get(),cmd[1].get()),(0x103,0x107));
        assert!(enable_dual_edu_bus_master(&t,0,bars,read,|_,_|panic!()).is_err());
        cmd[1].set(0x103);
        assert!(enable_dual_edu_bus_master(&t,2,bars,read,|_,_|panic!()).is_err());
        assert!(enable_dual_edu_bus_master(&t,0,[bars[1],bars[0]],read,|_,_|panic!()).is_err());
    }
    #[test]fn dual_bar_recheck_rejects_late_change(){
        let t=Topology::scan(dual_bar_fixture).unwrap();
        let mut reads=0;
        assert!(dual_edu_bars(&t,|a|{
            if a==0x80002810{reads+=1;if reads>2{return 0xfec00000;}}
            dual_bar_fixture(a)
        }).is_err());
    }
    #[test]fn edu_bme_readback_failure_rejected(){
        let read=|a|match a&255{0=>0x11e81234,4=>0x103,0x10=>0xfeb00000,_=>panic!()};
        assert_eq!(enable_edu_bus_master(edu_node(),0xfeb00000,read,|_,_|{}),Err(Error::Invalid));
        assert!(enable_edu_bus_master(edu_node(),0xfea00000,read,|_,_|panic!()).is_err());
    }
    #[test]fn bdf_address(){
        assert_eq!(address(Bdf{bus:3,device:4,function:7},252),Some(0x800327fc));
        assert_eq!(address(Bdf{bus:3,device:32,function:0},0),None);
    }
}

// G05A.6d.2 — bounded alias ownership model. Intel VT-d architecture:
// source identifiers select context entries. Inputs are trusted routing
// evidence, not merely a PCI scan; completeness and hardware provenance
// remain obligations of M. No device is assigned by this model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct RequesterClaim {
    pub sid: u16,
    pub group: u16,
    pub domain: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum AliasError { Capacity, Invalid, Conflict, Coverage }

#[allow(dead_code)]
pub(crate) fn check_requester_claims(
    observed: &[u16],
    claims: &[RequesterClaim],
) -> Result<(), AliasError> {
    const LIMIT: usize = 256;
    if observed.is_empty() || claims.is_empty() { return Err(AliasError::Coverage); }
    if observed.len() > LIMIT || claims.len() > LIMIT { return Err(AliasError::Capacity); }
    // Both sets are exact and canonical; duplicates are errors, never ignored.
    for (i, sid) in observed.iter().enumerate() {
        if observed[..i].contains(sid) { return Err(AliasError::Invalid); }
        if !claims.iter().any(|c| c.sid == *sid) { return Err(AliasError::Coverage); }
    }
    for (i, claim) in claims.iter().enumerate() {
        if claim.group == 0 || claim.domain == 0 { return Err(AliasError::Invalid); }
        if !observed.contains(&claim.sid) { return Err(AliasError::Coverage); }
        for previous in &claims[..i] {
            if previous.sid == claim.sid { return Err(AliasError::Conflict); }
            // All aliases in one independently established isolation group
            // must resolve to one domain. Different groups may share a domain.
            if previous.group == claim.group && previous.domain != claim.domain {
                return Err(AliasError::Conflict);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod alias_claim_tests {
    use super::*;
    fn c(sid: u16, group: u16, domain: u16) -> RequesterClaim {
        RequesterClaim { sid, group, domain }
    }
    #[test]
    fn complete_alias_group_and_independent_domain() {
        assert_eq!(check_requester_claims(&[0x20, 0x21, 0x28],
            &[c(0x20,1,1),c(0x21,1,1),c(0x28,2,2)]), Ok(()));
    }
    #[test]
    fn alias_cannot_cross_domains_or_groups() {
        assert_eq!(check_requester_claims(&[0x20,0x21],
            &[c(0x20,1,1),c(0x21,1,2)]), Err(AliasError::Conflict));
        assert_eq!(check_requester_claims(&[0x20],
            &[c(0x20,1,1),c(0x20,2,2)]), Err(AliasError::Conflict));
    }
    #[test]
    fn missing_extra_duplicate_and_reserved_claims() {
        assert_eq!(check_requester_claims(&[1,2], &[c(1,1,1)]), Err(AliasError::Coverage));
        assert_eq!(check_requester_claims(&[1], &[c(1,1,1),c(2,1,1)]), Err(AliasError::Coverage));
        assert_eq!(check_requester_claims(&[1,1], &[c(1,1,1)]), Err(AliasError::Invalid));
        assert_eq!(check_requester_claims(&[1], &[c(1,0,1)]), Err(AliasError::Invalid));
        assert_eq!(check_requester_claims(&[1], &[c(1,1,0)]), Err(AliasError::Invalid));
        assert_eq!(check_requester_claims(&[], &[]), Err(AliasError::Coverage));
    }
    #[test]
    fn capacity_is_checked_before_traversal() {
        assert_eq!(check_requester_claims(&[0;257], &[c(0,1,1)]), Err(AliasError::Capacity));
        assert_eq!(check_requester_claims(&[0], &[c(0,1,1);257]), Err(AliasError::Capacity));
    }
}

// Independently established group membership must be checked as well as SID
// coverage. A proposed assignment must not invent a separate group for an
// alias. The evidence still needs authenticated, complete routing provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct RequesterEvidence { pub sid: u16, pub group: u16 }

#[allow(dead_code)]
pub(crate) fn check_routing_evidence(
    observed: &[RequesterEvidence], claims: &[RequesterClaim],
) -> Result<(), AliasError> {
    if observed.len() > 256 || claims.len() > 256 { return Err(AliasError::Capacity); }
    let mut ids = [0u16; 256];
    for (i, entry) in observed.iter().enumerate() {
        if entry.group == 0 { return Err(AliasError::Invalid); }
        ids[i] = entry.sid;
        let claim = claims.iter().find(|c| c.sid == entry.sid)
            .ok_or(AliasError::Coverage)?;
        if claim.group != entry.group { return Err(AliasError::Conflict); }
    }
    check_requester_claims(&ids[..observed.len()], claims)
}

#[cfg(test)]
mod routing_evidence_tests {
    use super::*;
    #[test]
    fn assignment_cannot_split_a_measured_group() {
        let observed = [RequesterEvidence {sid: 0x20, group: 1},
                        RequesterEvidence {sid: 0x21, group: 1}];
        let first = RequesterClaim {sid: 0x20, group: 1, domain: 1};
        let second = RequesterClaim {sid: 0x21, group: 2, domain: 2};
        assert_eq!(check_routing_evidence(&observed, &[first, second]), Err(AliasError::Conflict));
        let same_group = RequesterClaim {group: 1, ..second};
        assert_eq!(check_routing_evidence(&observed, &[first, same_group]), Err(AliasError::Conflict));
        let safe = RequesterClaim {domain: 1, ..same_group};
        assert_eq!(check_routing_evidence(&observed, &[first, safe]), Ok(()));
    }
}
