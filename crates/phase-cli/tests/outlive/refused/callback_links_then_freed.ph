struct Seen { t: tensor<u8>[64], s: &[u8] }
fn ap(c: &mut Seen, f: fn(&mut Seen) -> i64) { f(c); c.t = tensor<u8>[64](66) }
fn main() -> i32 { let z = tensor<u8>[64](1); let mut c = Seen(tensor<u8>[64](65), z.as_flat()); ap(&mut c, |q: &mut Seen| { q.s = q.t.as_flat(); 1 }); println("{c.s[1]}"); 0 }
