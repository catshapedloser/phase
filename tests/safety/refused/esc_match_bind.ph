// refused: E_REGION_ESCAPE
enum E { X(i64), Y }
pub fn main() -> i32 {
  let r = match E::X(4) { E::X(v) => &v, E::Y => &0i64 }; print_i64(*r)
  0i32
}
