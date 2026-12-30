// refused: E_TYPE_MISMATCH
enum E { A, B }
fn f(a: &mut E) { *a = 3 }
fn main() -> i32 {
let mut s = E::A
f(&mut s)
return 0
}
