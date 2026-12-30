// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let a = [1i64,2i64]
let b = [0usize]
print_i64(a[b])
return 0
}
