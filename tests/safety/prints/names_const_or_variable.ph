// prints: 10 10 10 3 8 7 9 3 15 4995 296 11
// A variable that shares its name with a constant is the variable, and the constant is back once it is gone.
// The compiler written in Phase once put the constant in its place everywhere.
const WIDE: i64 = 3i64
const step: i64 = 4i64
copy struct point { WIDE: i64, y: i64 }
fn five() -> i64 { let mut a = 0i64
  while a * a < 25i64 { a = a + 1i64 }
  a }
fn area(WIDE: i64) -> i64 { WIDE * 2i64 }
fn inner() -> i64 { let WIDE = 9i64
  WIDE }
fn outer() -> i64 { WIDE }
fn named(step: i64, y: i64) -> i64 { step + y }
fn main() {
  print_i64(area(five()))
  let mut sum = 0i64
  for WIDE in 0i64..5i64 { sum = sum + WIDE }
  print_i64(sum)
  if sum == 10i64 { let WIDE = sum
    print_i64(WIDE) }
  print_i64(WIDE)
  let next = WIDE + five()
  if next > 0i64 { let WIDE = next
    print_i64(WIDE) }
  let mut turns = 1i64
  if next > 0i64 { let mut WIDE = 1i64
    WIDE = WIDE + 1i64
    WIDE += 5i64
    turns = WIDE }
  print_i64(turns)
  print_i64(inner())
  print_i64(outer())
  print_i64(point(five(), 2i64).WIDE * WIDE)
  region r {
    let out = alloc<i64>(1000) in r
    let WIDE = five()
    par for i in 0usize..1000usize { out[i] = (i as i64) * WIDE }
    print_i64(out[999])
  }
  // the turn number takes a place in the compiler that once still held a name from `named`
  print_i64(par reduce(+, 0i64) for i in 0i64..74i64 { step })
  let near = par reduce(+, 0i64) for i in 0i64..2i64 { i }
  print_i64(near + named(step, 6i64))
}
