// a tensor given as a slice inside an enum counts as the place, not its memory
enum V { No, Ye(&[u8]) }
fn main() -> i32 { let mut k = tensor<u8>[64](65); let r = &mut k; let s = V::Ye(&*r); *r = tensor<u8>[64](66); match s { V::Ye(q) => println("{q[1]}"), V::No => {} }; 0 }
