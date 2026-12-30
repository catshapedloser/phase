// HOLE: `for k in ks` walks a bitwise copy of the array; replacing an item's memory leaves the copy's later items dangling
struct K { t: tensor<u8>[64], n: i64 }
fn main() -> i32 { let n = cli_arg_count() as usize; let mut ks = [K(tensor<u8>[64](65), 1), K(tensor<u8>[64](67), 1)]; for k in ks { println("{k.t[n]}"); ks[1].t = tensor<u8>[64](70) }; 0 }
