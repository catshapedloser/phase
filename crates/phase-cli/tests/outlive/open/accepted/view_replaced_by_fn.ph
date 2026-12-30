// prints: 66 67
struct P { src: &[u8], at: usize }
fn load(p: &mut P, s: &[u8]) { p.src = s; p.at = 0 }
fn main() -> i32 { let mut a = tensor<u8>[64](65); let b = tensor<u8>[64](66); let mut p = P(a.as_flat(), 0); load(&mut p, b.as_flat()); a = tensor<u8>[64](67); println("{p.src[p.at]} {a[1]}"); 0 }
