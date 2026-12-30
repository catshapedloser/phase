// refused: E_TYPE_MISMATCH
fn twice<copy T>(x: T) -> (T, T) { (x, x) }
fn main() -> i32 {
let a = tensor<i64>[3](65)
let (b, c) = twice(a)
print_i64(b[0] + c[1])
return 0
}
