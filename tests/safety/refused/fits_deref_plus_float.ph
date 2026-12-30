// refused: E_TYPE_MISMATCH
fn f(a: &mut i64) { *a += 2.5 }
fn main() -> i32 {
let mut a = 1i64
f(&mut a)
print_i64(a)
return 0
}
