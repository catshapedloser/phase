// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let a = tensor<i64>[2](1i64)
print_i64(a as i64)
return 0
}
