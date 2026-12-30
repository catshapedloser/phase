// prints: 5 12 77 9 12 6
// Calling a built-in, a struct or a variant whose name is also a plain variable's. It passed the check and then failed to build.
copy struct max { k: i64, j: i64 }
enum shape { dot, circle(i64) }
fn five() -> i64 { let mut a = 0i64
  while a * a < 25i64 { a = a + 1i64 }
  a }
fn size(of: shape) -> i64 { match of { shape::dot => 1i64, shape::circle(shape) => shape } }
fn main() {
  let min = five()
  print_i64(min(min, 6i64))
  let abs = -7i64
  print_i64(abs(abs) + min)
  region r {
    let out = alloc<i64>(1000) in r
    par for i in 0usize..1000usize { out[i] = min((i as i64) * min, 77i64) }
    print_i64(out[999])
  }
  print_i64(max(4i64, 9i64).j)
  let max = 3i64
  print_i64(max(4i64, 9i64).j + max)
  let shape = 6i64
  print_i64(size(shape::circle(shape)))
}
