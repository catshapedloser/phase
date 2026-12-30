struct Row { t: tensor<u8>[0] }
fn setp(p: &mut &tensor<u8>[0], v: &tensor<u8>[0]) { *p = v }
fn main() -> i32 { let n = cli_arg_count() as usize + 9; let z = tensor<u8>[n](1); let mut p = &z; region q { let ks = alloc<Row>(300000) in q; let rs = &mut ks[0]; rs.t = tensor<u8>[n + 1](65); setp(&mut p, &rs.t) }; println("{p.len}"); 0 }
