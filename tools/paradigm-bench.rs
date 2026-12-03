//! Host-only benchmark runner. Same portable model is intended for future guest adapter.
#[path = "../kernel/src/paradigm_lab.rs"]
mod lab;
use std::{hint::black_box,time::Instant};
fn main(){
    let args:Vec<String>=std::env::args().collect();
    let samples:usize=args.get(1).map(|s|s.parse().expect("samples")).unwrap_or(30);
    let count:usize=args.get(2).map(|s|s.parse().expect("operations")).unwrap_or(4096);
    assert!((5..=1000).contains(&samples) && (128..=65536).contains(&count));
    let req:Vec<_>=(0..count).map(lab::workload).collect();
    let mut reference=vec![lab::EMPTY_EVIDENCE;count];
    let expected=lab::run(0,&req,&mut reference).unwrap();
    let mut out=vec![lab::EMPTY_EVIDENCE;count];
    // Warm up every variant and reject divergence before any measurements.
    for variant in 0..lab::VARIANTS.len(){
        assert_eq!(lab::run(variant,&req,&mut out),Some(expected));
        assert_eq!(out,reference);
    }
    println!("sample,variant,elapsed_ns,operations,applied,denied,missing");
    let applied=reference.iter().filter(|e|e.outcome==lab::Outcome::Applied).count();
    let denied=reference.iter().filter(|e|e.outcome==lab::Outcome::Denied).count();
    let missing=count-applied-denied;
    for sample in 0..samples {
        for offset in 0..lab::VARIANTS.len(){
            let v=(offset+sample)%lab::VARIANTS.len();
            let start=Instant::now();
            let result=black_box(lab::run(black_box(v),black_box(&req),black_box(&mut out)));
            let ns=start.elapsed().as_nanos();
            assert_eq!(result,Some(expected));assert_eq!(out,reference);
            println!("{sample},{},{ns},{count},{applied},{denied},{missing}",lab::VARIANTS[v]);
        }
    }
}
