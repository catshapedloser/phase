// every item of a tensor filled with one owned value shares its memory
fn main() -> i32 { let mut ks = tensor<tensor<u8>[64]>[2](tensor<u8>[64](65)); ks[0] = tensor<u8>[64](66); println("{ks[1][1]}"); 0 }
