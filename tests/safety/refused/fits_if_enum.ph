// refused: E_TYPE_MISMATCH
enum E { A, B }
fn main() -> i32 {
let e = E::A
if e { print_i64(1) }
return 0
}
