// C++ Highway | four numbers at a time
// prints: 20
use std::simd::{f32x4_new, f32x4_splat, f32x4_mul, f32x4_hsum}
fn main() -> i32 { let v = f32x4_mul(f32x4_new(1.0f32, 2.0f32, 3.0f32, 4.0f32), f32x4_splat(2.0f32)); println("{f32x4_hsum(v) as i64}"); 0 }
