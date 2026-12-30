// refused: E_IMMUT_ASSIGN
soa table P { x: i64, y: i64 }
pub fn main() -> i32 {
  region r { let  p = P::new(4usize) in r
    for i in 0usize..4usize { p.x[i] = 1i64
      p.y[i] = 5i64 }
    let mut k = p.x[0usize..4usize]
    par for i in 0usize..4usize { k[i] = p.y[3usize - i] }
    print_i64(k[0usize]) }
  0i32
}
