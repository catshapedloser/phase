// refused: E_IMMUT_ASSIGN
soa table P { x: i64, y: i64 }
fn fill(p: P) { p.x[0] = 1i64 }
pub fn main() -> i32 {
  region r { let mut p = P::new(4usize) in r
    fill(p) }
  0i32
}
