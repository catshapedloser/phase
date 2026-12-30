// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let a = [(1i64, 2i64), (1.5, 2.5)]
let (x, y) = a[1]
print_i64(x)
return 0
}
