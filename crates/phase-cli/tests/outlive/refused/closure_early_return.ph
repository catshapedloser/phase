// what a closure stores before an early `return` is lost
fn main() -> i32 { let z = tensor<u8>[64](1); let mut s = z.as_flat(); let p = &mut s; let f = |i: i64| { let t = tensor<u8>[64](65); if i > 0 { *p = t.as_flat(); return 1 }; 2 }; f(1); println("{s[1]}"); 0 }
