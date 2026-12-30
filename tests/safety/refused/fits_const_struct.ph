// refused: E_TYPE_MISMATCH
struct S { x: i64 }
const A: S = 5
fn main() -> i32 {
print_i64(A.x)
return 0
}
