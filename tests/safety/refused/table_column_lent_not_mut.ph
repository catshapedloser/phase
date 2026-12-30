// refused: E_IMMUT_BORROW
soa table P { x: i64, y: i64 }
pub fn main() -> i32 {
  region r { let p = P::new(4usize) in r
    let k = &mut p.x
    k[0] = 1i64 }
  0i32
}
