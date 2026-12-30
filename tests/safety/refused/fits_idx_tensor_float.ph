// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let a = tensor<i64>[3](7i64)
let f = 1.5
print_i64(a[f])
return 0
}
