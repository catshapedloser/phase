// tests/std_core_par_abi_test.ph
// Parallel loops as a compiled program runs them (std/core/par_abi.ph on Linux), with 64 threads
// on whatever machine this is:
// - tiny loops, uneven loops, loops inside loops and sums give the right answer
// - 2,000 tiny loops don't wait for threads that have nothing to do. The pool in C needed about
//   5 thousandths of a second for each one with more threads than cores, 10 seconds in all.

extern "C" {
  fn setenv(name: *u8, value: *u8, overwrite: i32) -> i32;
}

fn use_64_threads() {
  let name: [u8; 14] = [80u8, 72u8, 65u8, 83u8, 69u8, 95u8, 84u8, 72u8, 82u8, 69u8, 65u8, 68u8, 83u8, 0u8]
  let value: [u8; 3] = [54u8, 52u8, 0u8]
  let _ = setenv(&name[0] as *u8, &value[0] as *u8, 1i32)
}

fn heavy(i: usize, turns: usize) -> i64 {
  let mut x = i as i64
  for k in 0usize..turns {
    x = (x * 31i64 + k as i64) % 1000003i64
  }
  x
}

fn tiny_loops(a: &mut [i64]) -> bool {
  for i in 0usize..a.len { a[i] = 0i64 }
  for it in 0usize..2000usize {
    par for i in 0usize..a.len { a[i] = a[i] + (i + it) as i64 }
  }
  for i in 0usize..a.len {
    if a[i] != (2000usize * i + 1999000usize) as i64 { return false }
  }
  true
}

// Tiny at first, then longer and longer, and most of the work is at the end.
fn uneven_loops(a: &mut [i64]) -> bool {
  let mut turns = 0usize
  while turns < 300usize {
    #tile(4) par for i in 0usize..300usize { a[i] = heavy(i, turns * (i / 75usize)) }
    for i in 0usize..300usize {
      if a[i] != heavy(i, turns * (i / 75usize)) { return false }
    }
    turns += 7usize
  }
  true
}

fn loops_in_loops(a: &mut [i64]) -> bool {
  for it in 0usize..50usize {
    #tile(8) par for j in 0usize..64usize {
      let s: i64 = par reduce(+, 0) for i in 0usize..1000usize { (i * j + it) as i64 }
      a[j] = s
    }
    for j in 0usize..64usize {
      if a[j] != (499500usize * j + 1000usize * it) as i64 { return false }
    }
  }
  true
}

fn sums() -> bool {
  let mut n = 1usize
  while n < 3000000usize {
    let whole: i64 = par reduce(+, 0) for i in 0usize..n { i as i64 }
    let half: f64 = par reduce(+, 0.0) for i in 0usize..n { i as f64 * 0.5 }
    if whole != (n * (n - 1usize) / 2usize) as i64 { return false }
    if half != whole as f64 * 0.5 { return false }
    n = n * 3usize + 1usize
  }
  true
}

fn main() -> i32 {
  use_64_threads()
  region r {
    let a: &mut [i64] = alloc<i64>(4096usize) in r
    let from = now_ns()
    if !tiny_loops(a) { println("FAIL tiny loops: wrong numbers"); return 1i32 }
    let ms = (now_ns() - from) / 1000000
    if ms > 2000 { println("FAIL tiny loops: 2,000 of them took {ms} ms"); return 2i32 }
    if !uneven_loops(a) { println("FAIL uneven loops"); return 3i32 }
    if !loops_in_loops(a) { println("FAIL loops in loops"); return 4i32 }
    if !sums() { println("FAIL sums"); return 5i32 }
  }
  println("PARALLEL LOOPS PASSED")
  0i32
}
