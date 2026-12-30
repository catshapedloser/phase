// refused: E_TYPE_MISMATCH
enum E { A, B }
pub fn main() -> i32 {
  let e = E::A; let q = e[0]; print_i64(1)
  0i32
}
