// stops: index out of bounds
fn poke(p: &mut usize) -> i64 { *p = 4000
return 0
}
fn main() -> i32 { let mut ix: [usize; 4] = [0,1,2,3]
let b: [i64; 4] = [1,2,3,4]
let r: i64 = poke(&mut ix[0]) + b[ix[0]]
print_i64(r)
return 0
}
