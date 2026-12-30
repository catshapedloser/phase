// prints: 4

pub fn main() -> i32 {
  let mut n = 0i64; for i in 0..3 { for j in 0..3 { if j == 1 { continue }; if i == 2 { break }; n += 1 } }; print_i64(n)
  0i32
}
