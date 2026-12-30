// a function hands a view of its own local to a closure it was given, which keeps it
fn ap(f: aff fn(&[u8]) -> i64) { let t = tensor<u8>[64](65); f(t.as_flat()); }
fn main() -> i32 { let z = tensor<u8>[64](1); let mut s = z.as_flat(); let p = &mut s; ap(|v: &[u8]| { *p = v; 1 }); println("{s[1]}"); 0 }
