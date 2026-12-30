// prints: 9
struct F { px: tensor<u8>[8], w: i64 }
struct A { f: &F }
struct B { a: &A }
fn px(b: &B) -> &[u8] { b.a.f.px.as_flat() }
fn main() -> i32 { let f = F(tensor<u8>[8](9), 4); let p = { let a = A(&f); let b = B(&a); px(&b) }; println("{p[2]}"); 0 }
