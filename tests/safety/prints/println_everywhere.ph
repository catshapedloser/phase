// prints: in sq 3 -9223372036854775808 9 "q" 0.000 0.1 neg 0,1,2, 0.12 2.67 0.01 -1.50 999999999999.00 in sq 2 4 4 true 1
fn sq(x: i64) -> i64 { println("in sq {x}"); x * x }
fn main() -> i32 {
  let m = -9223372036854775807i64 - 1i64
  println("{m} {sq(3)} \"q\" {:.3} {:.1}", -0.0004, 0.05)
  let r = if m < 0i64 { println("neg"); 1i64 } else { 2i64 }
  for i in 0..3 { print("{i},") }
  println("")
  println(0.125, 2.675, 0.005, -1.5, 999999999999.0)
  println(sq(2), 4i32,
    true)
  println(r)
  0
}
