// tests/std_core_par_abi_c_names_test.ph
// The threads in std/core/par_abi.ph need some C functions that the older ones in
// runtime/phase_rt.c do without. A program that has its own functions with those names keeps the
// older threads, so a parallel loop never runs one of these.

fn wrong(name: str) -> i32 {
  println("FAIL a parallel loop called our {name}")
  1i32
}

pub fn clock_gettime(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("clock_gettime") } }
pub fn pthread_atfork(a: i64) -> i32 { if a == -1i64 { 0i32 } else { wrong("pthread_atfork") } }
pub fn pthread_detach(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("pthread_detach") } }
pub fn pthread_mutex_trylock(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("pthread_mutex_trylock") } }
pub fn sem_init(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("sem_init") } }
pub fn sem_post(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("sem_post") } }
pub fn sem_wait(a: i64) -> i32 { if a == 0i64 { 0i32 } else { wrong("sem_wait") } }

fn main() -> i32 {
  let mut all = 0i64
  for _ in 0usize..20usize {
    let s: i64 = par reduce(+, 0) for i in 0usize..100000usize { i as i64 }
    all += s
  }
  if all != 99999000000i64 { println("FAIL the sum is {all}"); return 1i32 }
  if sem_wait(0i64) + sem_post(0i64) + clock_gettime(0i64) != 0i32 { return 2i32 }
  println("C NAMES PASSED")
  0i32
}
