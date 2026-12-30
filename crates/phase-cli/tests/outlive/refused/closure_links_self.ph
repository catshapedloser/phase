// a closure stores a view of something inside that same thing
struct Seen { t: tensor<u8>[64], s: &[u8] }
fn main() -> i32 { let z = tensor<u8>[64](1); let mut c = Seen(tensor<u8>[64](65), z.as_flat()); let f = |q: &mut Seen| { q.s = q.t.as_flat(); 1 }; f(&mut c); c.t = tensor<u8>[64](66); println("{c.s[1]}"); 0 }
