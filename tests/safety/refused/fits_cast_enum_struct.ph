// refused: E_TYPE_MISMATCH
enum E { A, B }
struct S { x: i64 }
fn main() -> i32 {
let e = E::A as S
print_i64(e.x)
return 0
}
