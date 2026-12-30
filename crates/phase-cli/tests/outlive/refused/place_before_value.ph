// the build finds the place to write before it works out the new value, the check after
struct Keep { t: tensor<u8>[64] }
fn bump(b: &mut Keep) -> u8 { b.t = tensor<u8>[64](66); 7 }
fn main() -> i32 { let mut b = Keep(tensor<u8>[64](65)); b.t[1] += bump(&mut b); println("{b.t[1]}"); 0 }
