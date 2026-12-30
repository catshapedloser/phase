// refused: E_TYPE_MISMATCH
struct T { y: f64 }
struct S { x: i64 }
fn main() -> i32 {
let t = T(1.5)
let s = t as S
print_i64(s.x)
return 0
}
