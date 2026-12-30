// refused: E_BORROW_ALIAS
soa table P { x: i64, y: i64 }
pub fn main() -> i32 {
  region r { let mut p = P::new(4usize) in r
    for i in 0usize..4usize { p.x[i] = 1i64 }
    let mut k = p.x[0usize..4usize]
    let z = p.x[1usize]
    k[1usize] = 7i64 + z
    print_i64(k[1usize]) }
  0i32
}
