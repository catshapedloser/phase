// prints: 3 1 0 7 1
// fixed: `i as f32 < n` was read as a type with parts in < >, so a comparison right after `as` didn't build (issue 132)

fn under(n: f32) -> i64 {
  let mut many = 0
  for i in 0..10 { if i as f32 < n { many += 1 } }
  many
}

fn main() {
  let k = 5
  println("{under(3.0f32)}")
  if k as i32 < 6i32 { println("1") } else { println("0") }
  if k as u8 < 5u8 { println("1") } else { println("0") }
  let mut j = 0
  while j as f64 < 6.5 { j += 1 }
  println("{j}")
  if (k as i64) < 6 && k as u32 << 1u32 == 10u32 { println("1") } else { println("0") }
}
