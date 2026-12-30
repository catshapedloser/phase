// a tensor made inside a region lives in the region. It printed 65, so the sanitizer has not confirmed this one
struct Keep { t: tensor<u8>[64], n: i64 }
fn set(k: &mut Keep, t: tensor<u8>[64]) { k.t = t }
fn main() -> i32 { let mut k = Keep(tensor<u8>[64](1), 1); region r { set(&mut k, tensor<u8>[64](65)) }; println("{k.t[1]}"); 0 }
