// prints: 211918734 4 255 245 -2147483648 2147483647 -2147483645 14 20 10 9 -32767 32766 32754 4 4294967295 1 18446744073709551613 628919584683901914 -9223372036854775808
// fixed: +%, -% and *% say on purpose that a number may run over, for every size of whole number

struct Mix { h: u64, k: [u32; 2] }

fn next(calls: &mut [i64]) -> usize {
  calls[0] = calls[0] + 1
  0usize
}

fn hash(text: &[u8]) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..text.len { h = (h ^ (text[i] as u64)) *% 1099511628211 }
  h
}

fn main() {
  let mut seed: u32 = 7u32
  for i in 0..5 { seed = seed *% 1664525 +% 1013904223 }
  println("{seed}")
  let small: u8 = 250u8
  println("{small +% 10u8} {small -% 251u8} {small *% 2u8 +% 1u8}")
  let big: i32 = 2147483647i32
  println("{big +% 1i32} {0i32 -% big -% 2i32} {-big *% 3i32}")
  // `*%` binds like `*`, `+%` like `+`
  println("{2 +% 3 *% 4} {(2 +% 3) *% 4} {20 -% 5 -% 5} {7 % 4 *% 3}")
  let mut x: i16 = 32767i16
  x +%= 2i16
  println("{x}")
  x -%= 3i16
  println("{x}")
  x *%= 7i16
  println("{x}")
  let mut a: [u32; 3] = [4294967295u32, 1u32, 3u32]
  a[0] +%= 5u32
  a[1 + 1] *%= 2863311531u32
  a[1] -%= 2u32
  println("{a[0]} {a[1]} {a[2]}")
  let mut m = Mix { h: 1u64, k: [9u32, 8u32] }
  m.h -%= 2u64
  m.h = m.h *% 3u64
  println("{m.h}")
  let words = [104u8, 105u8]
  println("{hash(&words)}")
  let long = 9223372036854775807
    +% 1
  println("{long}")
}
