// refused: E_PAR_EXIT
fn g(a: &mut [i64]) -> () { par for i in 0..a.len { if i == 2 { return; }
a[i] = 1 } }
pub fn main() -> i32 {
  let mut a = [0, 0, 0, 0]; g(&mut a); print_i64(a[3])
  0i32
}
