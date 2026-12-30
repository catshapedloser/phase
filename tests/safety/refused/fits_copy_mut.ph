// refused: E_TYPE_MISMATCH
fn twice<copy T>(x: T) -> (T, T) { (x, x) }
fn main() -> i32 {
let mut a = 1i64
let (b, c) = twice(&mut a)
*b = 2
*c = 3
print_i64(a)
return 0
}
