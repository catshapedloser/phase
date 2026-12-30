// prints: 3 2 9
struct S { x: i64 }
fn f(a: &mut S, b: &mut f32, c: &mut u8) { *a = S(3)
*b = 2.0
*c = 9 }
fn main() -> i32 {
let mut s = S(1)
let mut b = 1.0f32
let mut c = 1u8
f(&mut s, &mut b, &mut c)
println("{s.x} {b} {c}")
return 0
}
