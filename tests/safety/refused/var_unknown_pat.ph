// refused: E_UNBOUND_VAR
enum M { F, S }
pub fn main() -> i32 {
  let m = M::F; match m { M::Turbo => print_i64(1), _ => print_i64(2) }
  0i32
}
