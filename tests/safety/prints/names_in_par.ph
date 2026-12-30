// prints: 1 1 1 1 1 1
// A variable that shares its name with a function, a constant, a struct or a built-in, used in a parallel
// loop. It once failed to build, and the constant quietly took the variable's place.
const WIDTH: i64 = 3i64
copy struct point { x: i64 }
fn step(x: i64) -> i64 { x + 1i64 }
fn five() -> i64 { let mut a = 0i64
  while a * a < 25i64 { a = a + 1i64 }
  a }
fn slow(x: i64) -> i64 { let mut a = x
  for k in 0i64..200i64 { a = (a ^ k) * 3i64 & 0xffffi64 }
  a }
fn main() {
  region r {
    let out = alloc<i64>(100000) in r
    let step = five()
    let WIDTH = five()
    let min = five()
    let point = point(five())
    let right = slow(99999i64 * five())
    par for i in 0usize..100000usize { out[i] = slow((i as i64) * step) }
    println(if out[99999] == right { 1 } else { 0 })
    par for i in 0usize..100000usize { out[i] = slow((i as i64) * WIDTH) }
    println(if out[99999] == right { 1 } else { 0 })
    par for i in 0usize..100000usize { out[i] = slow((i as i64) * min) }
    println(if out[99999] == right { 1 } else { 0 })
    par for i in 0usize..100000usize { out[i] = slow((i as i64) * point.x) }
    println(if out[99999] == right { 1 } else { 0 })
    par for i in 0usize..100000usize { out[i] = slow(step(i as i64) + step) }
    println(if out[99999] == slow(100005i64) { 1 } else { 0 })
    let sum = par reduce(+, 0i64) for i in 0i64..1000i64 { i * step }
    println(if sum == 2497500i64 { 1 } else { 0 })
  }
}
