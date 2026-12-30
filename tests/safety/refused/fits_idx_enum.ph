// refused: E_TYPE_MISMATCH
enum E { A, B }
fn main() -> i32 {
let a = [1i64,2i64]
print_i64(a[E::B])
return 0
}
