// refused: E_UNKNOWN_FIELD
enum E { A, B }
pub fn main() -> i32 {
  let n = E::A; let m = n.foo; print_i64(1)
  0i32
}
