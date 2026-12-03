#![no_std]
#![no_main]
// Standalone UEFI research application. It runs only the pure Rust model.
// No boot-services calls, file access, DMA, network or internal disk writes.
#[path = "../kernel/src/paradigm_lab.rs"]
mod lab;
use core::{ffi::c_void,panic::PanicInfo};
type Status=usize;
const ERROR:Status=1usize<<(usize::BITS-1);
const N:usize=128;
#[repr(C)]
struct Header{signature:u64,revision:u32,size:u32,crc:u32,reserved:u32}
#[repr(C)]
struct Console{reset:usize,output:unsafe extern "efiapi" fn(*mut Console,*const u16)->Status}
#[repr(C)]
struct SystemTable{
    header:Header,firmware_vendor:*mut u16,firmware_revision:u32,
    console_in_handle:*mut c_void,console_in:*mut c_void,
    console_out_handle:*mut c_void,console_out:*mut Console,
}
fn print(c:*mut Console,s:&str)->bool{
    let mut buffer=[0u16;96];
    if s.len()>=buffer.len() || !s.is_ascii(){return false;}
    for (i,b) in s.bytes().enumerate(){buffer[i]=u16::from(b);}
    unsafe{((*c).output)(c,buffer.as_ptr())==0}
}
// TSC ticks are not CPU core cycles or seconds. CPUID serialization
// brackets the measurement; timer and serialization overhead is included.
const SAMPLES:usize=9;
fn tsc_available()->bool{
    unsafe{core::arch::x86_64::__cpuid(1).edx&(1<<4)!=0}
}
fn tsc()->u64{
    use core::{arch::x86_64::{__cpuid,_rdtsc},hint::black_box,
        sync::atomic::{compiler_fence,Ordering}};
    compiler_fence(Ordering::SeqCst);
    unsafe{
        black_box(__cpuid(0));
        let ticks=_rdtsc();
        black_box(__cpuid(0));
        compiler_fence(Ordering::SeqCst);
        ticks
    }
}
fn number(c:*mut Console,mut n:u64)->bool{
    let mut b=[b'0';20];let mut i=b.len();
    loop{i-=1;b[i]=b'0'+(n%10) as u8;n/=10;if n==0{break;}}
    match core::str::from_utf8(&b[i..]){Ok(s)=>print(c,s),Err(_)=>false}
}
fn measure(c:*mut Console,requests:&[lab::Request;N],reference:&[lab::Evidence;N],
    expected:[lab::State;lab::N],trace:&mut [lab::Evidence;N])->bool{
    if !tsc_available(){return print(c,"BEE:G05B:TSC:UNSUPPORTED\r\n");}
    if !print(c,"BEE:G05B:TSC:BEGIN:128:9\r\n"){return false;}
    for sample in 0..SAMPLES{
        for offset in 0..lab::VARIANTS.len(){
            let v=(offset+sample)%lab::VARIANTS.len();
            let start=tsc();
            let state=core::hint::black_box(lab::run(core::hint::black_box(v),
                core::hint::black_box(requests),core::hint::black_box(&mut *trace)));
            let end=tsc();
            let Some(delta)=end.checked_sub(start).filter(|d|*d>0)else{return false;};
            if state!=Some(expected)||trace!=reference{return false;}
            if !print(c,"BEE:G05B:TSC:SAMPLE:")||!number(c,sample as u64)||
                !print(c,":")||!print(c,lab::VARIANTS[v])||!print(c,":")||
                !number(c,delta)||!print(c,"\r\n"){return false;}
        }
    }
    print(c,"BEE:G05B:TSC:PASS\r\n")
}
#[no_mangle]
extern "efiapi" fn efi_main(_image:*mut c_void,table:*mut SystemTable)->Status{
    if table.is_null(){return ERROR|2;}
    let c=unsafe{
        if (*table).header.signature!=0x5453595320494249 ||
            ((*table).header.size as usize)<core::mem::size_of::<SystemTable>(){return ERROR|2;}
        (*table).console_out
    };
    if c.is_null(){return ERROR|2;}
    if !print(c,"BEE:G05B:UEFI:BEGIN\r\n"){return ERROR|7;}
    let requests:[lab::Request;N]=core::array::from_fn(lab::workload);
    let mut reference=[lab::EMPTY_EVIDENCE;N];
    let mut trace=[lab::EMPTY_EVIDENCE;N];
    let Some(expected)=lab::run(0,&requests,&mut reference)else{return ERROR|7;};
    if reference[0].outcome!=lab::Outcome::Applied ||
        reference[2].outcome!=lab::Outcome::Denied ||
        reference[7].outcome!=lab::Outcome::Missing{return ERROR|7;}
    for (i,name) in lab::VARIANTS.iter().enumerate(){
        if lab::run(i,&requests,&mut trace)!=Some(expected)||trace!=reference{
            let _=print(c,"BEE:G05B:UEFI:FAIL\r\n");return ERROR|7;
        }
        if !print(c,"BEE:G05B:VARIANT:")||!print(c,name)||!print(c,":PASS\r\n"){return ERROR|7;}
    }
    if !measure(c,&requests,&reference,expected,&mut trace){let _=print(c,"BEE:G05B:UEFI:FAIL\r\n");return ERROR|7;}
    if !print(c,"BEE:G05B:UEFI:PASS\r\n"){return ERROR|7;}
    // Return to firmware. No ExitBootServices and no kernel/security claim.
    0
}
#[panic_handler]
fn panic(_info:&PanicInfo)->!{loop{core::hint::spin_loop();}}
