// prints: 2.00 2.00 -0.50 7 3
// fixed: 0a5ab2b the compiler written in Phase read v[i] of a lane as if v were a list, and stopped
fn whole(x: f64) -> f64 { let v = f64x2::splat(x).round(); v[0usize] }
pub fn main() -> i32 { let half = f32x4::splat(-0.5f32); let seven = i32x4::splat(7i32); let mut n = 0i64
  for i in 0..4 { if half[i] < 0.0f32 && seven[i] == 7i32 && i > 0 { n += 1i64 } }
  println("{whole(2.5)} {whole(1.5)} {half[3usize]} {seven[2usize]} {n}")
  0i32 }
