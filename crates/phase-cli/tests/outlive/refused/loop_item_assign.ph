struct Keep { t: tensor<u8>[64], n: i64 }
fn main() -> i32 { let mut ks = [Keep(tensor<u8>[64](65), 1), Keep(tensor<u8>[64](67), 2)]; for k in &mut ks { k.t = tensor<u8>[64](66) }; let z = tensor<u8>[64](90); println("{ks[0].t[1]} {ks[1].t[1]} {z[0]}"); 0 }
