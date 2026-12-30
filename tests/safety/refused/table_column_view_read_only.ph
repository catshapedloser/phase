// refused: E_IMMUT_ASSIGN
soa table P { x: i64, y: i64 }
fn f(p: &P) -> () { let mut k = p.x[0usize..2usize]
  k[0usize] = 7i64 }
pub fn main() -> i32 {
  region r { let mut p = P::new(4usize) in r
    f(&p)
    print_i64(p.x[0usize]) }
  0i32
}
