//! Legacy PCI configuration mechanism 1, fixed Q35 laboratory.
//! Read-only inventory, not requester coverage or bus-master control.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct Function {
    pub device:u8,pub function:u8,pub vendor:u16,pub product:u16,
    pub command:u16,pub header:u8,pub class:u16,
}
pub(crate) fn address(device:u8,function:u8,offset:u8)->Option<u32>{
    if device>=32 || function>=8 || offset&3!=0{return None;}
    Some(0x80000000|(u32::from(device)<<11)|(u32::from(function)<<8)|u32::from(offset))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error { Capacity, Invalid }
pub(crate) fn scan(mut read:impl FnMut(u32)->u32,mut visit:impl FnMut(Function)->bool)->Result<u16,Error>{
    let mut count=0;
    for device in 0..32 {
        // Scan every function, including unexpected nonzero functions.
        for function in 0..8 {
            let mut reg=|offset|read(address(device,function,offset).unwrap());
            let id=reg(0);
            if id as u16==0xffff {continue;}
            if id as u16==0{return Err(Error::Invalid);}
            let command=reg(4) as u16;
            let class=(reg(8)>>16) as u16;
            let header=(reg(12)>>16) as u8;
            if header&0x7f>2{return Err(Error::Invalid);}
            if !visit(Function{device,function,vendor:id as u16,product:(id>>16) as u16,command,header,class}){
                return Err(Error::Capacity);
            }
            count+=1;
        }
    }
    Ok(count)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn address_bounds(){
        assert_eq!(address(31,7,252),Some(0x8000fffc));
        assert_eq!(address(32,0,0),None);
        assert_eq!(address(0,8,0),None);
        assert_eq!(address(0,0,1),None);
    }
    #[test]fn empty_bus(){
        let mut reads=0;
        assert_eq!(scan(|_|{reads+=1;u32::MAX},|_|panic!()),Ok(0));
        assert_eq!(reads,256);
    }
    fn sample(a:u32)->u32{
        if a&0xff00!=0x1900{return u32::MAX;}
        match a&255{0=>0x12348086,4=>4,8=>0x06040000,12=>0x00010000,_=>panic!()}
    }
    #[test]fn nonzero_function_and_master(){
        assert_eq!(scan(sample,|f|{
            assert_eq!((f.device,f.function,f.vendor,f.product),(3,1,0x8086,0x1234));
            assert_eq!((f.command,f.header,f.class),(4,1,0x0604));true
        }),Ok(1));
    }
    #[test]fn capacity(){assert_eq!(scan(sample,|_|false),Err(Error::Capacity));}
    #[test]fn invalid_header(){
        assert_eq!(scan(|a|if a&255==12{0x007f0000}else{sample(a)},|_|true),Err(Error::Invalid));
    }
}
