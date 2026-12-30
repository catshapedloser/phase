// refused: E_TYPE_MISMATCH
struct T { y: f64 }
struct S { x: i64 }
fn main() -> i32 {
let a = [S(1), T(1.5)]
print_i64(a[1].x)
return 0
}
