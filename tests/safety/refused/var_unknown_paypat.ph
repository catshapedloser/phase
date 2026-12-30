// refused: E_UNBOUND_VAR
enum M { F, S(i64) }
pub fn main() -> i32 {
  let m = M::F; match m { M::T(x) => print_i64(x), _ => print_i64(2) }
  0i32
}
