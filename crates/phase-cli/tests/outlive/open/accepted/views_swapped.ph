// prints: 65
struct Two { a: &[u8], b: &[u8] }
fn sw(t: &mut Two) { let x = t.a; t.a = t.b; t.b = x }
fn main() -> i32 { let p = tensor<u8>[64](65); let mut q = tensor<u8>[64](66); let mut t = Two(p.as_flat(), q.as_flat()); sw(&mut t); q = tensor<u8>[64](9); let n = cli_arg_count() as usize; println("{t.b[n]}"); 0 }
