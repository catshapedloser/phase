// refused: E_TYPE_MISMATCH
fn f(a: &mut [i64; 2]) { *a = [1, 2, 3] }
fn main() -> i32 {
let mut s = [1i64, 2i64]
f(&mut s)
print_i64(s[0])
return 0
}
