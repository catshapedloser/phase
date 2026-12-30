// Regression test: piped write_stdout_bytes stays byte-exact without per-call
// fflush(stdout), and explicit stdout_flush() delivers pending bytes immediately.
#![no_prelude]

fn main() -> i32 {
  let w0 = write_stdout_bytes("READY:")
  if w0 != 6 {
    return 1i32
  }
  stdout_flush()
  let mut reply: [u8; 8] = [0u8; 8]
  let n = read_stdin_line(&mut reply)
  let mut i: i64 = 0
  while i < 10000 {
    let w = write_stdout_bytes("abc")
    if w != 3 {
      return 3i32
    }
    i = i + 1
  }
  if n > 0 {
    let w1 = write_stdout_bytes(&reply[0usize..(n as usize)])
    if w1 != n {
      return 4i32
    }
  }
  let w2 = write_stdout_bytes("\n")
  if w2 != 1 {
    return 5i32
  }
  return 0i32
}
