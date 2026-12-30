// tests/std_core_par_abi_fork_test.ph
// Linux: one thread runs parallel loops all the time while the main thread forks. The child has only
// the thread that forked, so it must not wait for a lock or a worker that stayed behind.

extern "C" {
  fn pthread_create(thread: *mut u64, attr: *u8, start: *u8, arg: *mut u8) -> i32;
  fn fork() -> i32;
  fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
  fn alarm(seconds: u32) -> u32;
  fn _exit(code: i32);
}

fn sum(n: usize) -> i64 {
  let s: i64 = par reduce(+, 0) for i in 0usize..n { i as i64 }
  s
}

fn always_busy(arg: *mut u8) -> *mut u8 {
  while true {
    if sum(100000usize) != 4999950000i64 { _exit(3i32) }
  }
  return arg
}

fn main() -> i32 {
  let _ = alarm(100u32)
  let mut id: [u64; 1] = [0u64; 1]
  if pthread_create(&mut id[0] as *mut u64, 0usize as *u8, always_busy as *u8, 0usize as *mut u8) != 0i32 {
    println("FAIL no thread")
    return 1i32
  }
  for k in 0usize..1000usize {
    let child = fork()
    if child == 0i32 {
      let _ = alarm(10u32) // ends a child that waits for ever
      let mut good = true
      for _ in 0usize..5usize {
        if sum(100000usize) != 4999950000i64 { good = false }
      }
      _exit(if good { 0i32 } else { 1i32 })
    }
    let mut status: [i32; 1] = [0i32; 1]
    if waitpid(child, &mut status[0] as *mut i32, 0i32) != child || status[0] != 0i32 {
      println("FAIL child {k} ended with {status[0]}")
      return 2i32
    }
  }
  println("FORKS PASSED")
  0i32
}
