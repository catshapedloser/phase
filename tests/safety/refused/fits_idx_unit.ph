// refused: E_TYPE_MISMATCH
fn f() { print_i64(2) }
fn main() -> i32 {
let a = [1i64,2i64]
print_i64(a[f()])
return 0
}
