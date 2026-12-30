// prints: 65 65 2
struct P { src: &[u8], at: usize }
fn next(p: &mut P) -> u8 { let c = p.src[p.at]; p.at += 1; c }
fn main() -> i32 { let b = tensor<u8>[64](65); let mut p = P(b.as_flat(), 0); let c = next(&mut p); let d = next(&mut p); println("{c} {d} {p.at}"); 0 }
