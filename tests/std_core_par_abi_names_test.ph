// tests/std_core_par_abi_names_test.ph
// A program may give its functions any name, also names that std/core/par_abi.ph uses for its own
// functions or that C has for reading a file. Parallel loops must build, give the right answer and
// never run one of these.

pub fn get(a: &[i64], i: usize) -> i64 { if i < a.len { a[i] } else { 0i64 } }
pub fn put(a: &mut [i64], i: usize, v: i64) { if i < a.len { a[i] = v } }
pub fn less(a: i64, b: i64) -> bool { a < b }
pub fn lock(door: i64) -> i64 { door + 1i64 }
pub fn unlock(door: i64) -> i64 { door - 1i64 }
pub fn mix(a: i64, b: i64) -> i64 { a * 3i64 + b }
pub fn append(a: i64) -> i64 { a * 10i64 }
pub fn need(a: i64) -> i64 { a + 7i64 }
pub fn leave(a: i64) -> i64 { a - 7i64 }
pub fn watch(a: i64) -> i64 { a }
pub fn run_loop(a: i64) -> i64 { a }

pub fn open(door: i64, key: i64) -> i32 {
  println("FAIL the loop opened our door with {key}")
  5i32
}
pub fn read(page: i64) -> i64 {
  println("FAIL the loop read our page {page}")
  0i64
}
pub fn close(door: i64) -> i32 {
  println("FAIL the loop closed our door {door}")
  0i32
}

fn main() -> i32 {
  let mut a: [i64; 4] = [1i64, 2i64, 3i64, 4i64]
  put(&mut a, 1usize, 20i64)
  let mut all = 0i64
  for _ in 0usize..20usize {
    let s: i64 = par reduce(+, 0) for i in 0usize..100000usize { i as i64 }
    all += s
  }
  if all != 99999000000i64 { println("FAIL the sum is {all}"); return 1i32 }
  let ours = get(&a, 1usize) + lock(1i64) + unlock(1i64) + mix(1i64, 2i64) + append(1i64) + need(1i64) + leave(7i64) + watch(1i64) + run_loop(1i64)
  if ours != 47i64 || less(2i64, 1i64) { println("FAIL our own functions gave {ours}"); return 2i32 }
  println("NAMES PASSED")
  0i32
}
