// refused: E_TYPE_MISMATCH
struct S { x: i64 }
struct T { x: f64 }
fn f(a: &mut S) { *a = T(1.5) }
fn main() -> i32 {
let mut s = S(1)
f(&mut s)
print_i64(s.x)
return 0
}
