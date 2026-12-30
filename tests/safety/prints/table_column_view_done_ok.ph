// prints: 7
soa table P { x: i64, y: i64 }
pub fn main() -> i32 {
  region r { let mut p = P::new(4usize) in r
    for i in 0usize..4usize { p.x[i] = 1i64 }
    let k = &mut p.x[0usize..4usize]
    k[0usize] = 7i64
    print_i64(p.x[0usize]) }
  0i32
}
