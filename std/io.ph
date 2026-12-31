// std/io.ph: Pure safe Phase stdin/stdout/stderr and CLI argument helpers.

pub fn read_all_stdin() -> tensor<u8>[0] {
  __phase_std_io_stdin()
}

fn __phase_std_io_stdin() -> tensor<u8>[0] {
  let mut cap: usize = 4096
  let mut buf = tensor<u8>[cap](0)
  let mut len: usize = 0
  let mut chunk = tensor<u8>[4096](0)
  while true {
    let got = read_stdin_bytes(chunk.as_flat_mut())
    if got <= 0 {
      break
    }
    let gn = got as usize
    if len + gn > cap {
      let mut ncap = cap * 2
      while ncap < len + gn {
        ncap = ncap * 2
      }
      let mut nb = tensor<u8>[ncap](0)
      for i in 0..len {
        nb[i] = buf[i]
      }
      buf = nb
      cap = ncap
    }
    for i in 0..gn {
      buf[len + i] = chunk[i]
    }
    len += gn
  }
  let mut out = tensor<u8>[len](0)
  for i in 0..len {
    out[i] = buf[i]
  }
  out
}

pub fn write_out(data: &[u8]) -> i64 {
  write_stdout_bytes(data)
}

pub fn write_err(data: &[u8]) -> i64 {
  write_stderr_bytes(data)
}

pub fn cli_arg_len(idx: usize) -> i64 {
  let mut tmp = tensor<u8>[4096](0)
  cli_arg_bytes(idx, tmp.as_flat_mut())
}

pub fn print_i64(x: i64) {
  let mut buf = tensor<u8>[24](0)
  let mut pos: usize = 24
  pos = pos - 1
  buf[pos] = 10 as u8
  if x == 0i64 {
    pos = pos - 1
    buf[pos] = 48 as u8
  } else {
    let neg = x < 0i64
    let mut n = x
    if neg {
      while n != 0i64 {
        let q = n / 10i64
        let rem = -(n - q * 10i64)
        pos = pos - 1
        buf[pos] = (48i64 + rem) as u8
        n = q
      }
      pos = pos - 1
      buf[pos] = 45 as u8
    } else {
      while n != 0i64 {
        let q = n / 10i64
        let rem = n - q * 10i64
        pos = pos - 1
        buf[pos] = (48i64 + rem) as u8
        n = q
      }
    }
  }
  let nbytes = 24usize - pos
  let mut out = tensor<u8>[nbytes](0)
  for i in 0usize..nbytes {
    out[i] = buf[pos + i]
  }
  let _ = write_stdout_bytes(out.as_flat())
}

pub fn cli_arg_i64(idx: usize) -> Option<i64> {
  let mut buf = tensor<u8>[64](0)
  let got = cli_arg_bytes(idx, buf.as_flat_mut())
  if got <= 0i64 || got > 64i64 {
    return None
  }
  let n = got as usize
  let mut i: usize = 0usize
  let mut neg = false
  if buf[0usize] == 45u8 {
    neg = true
    i = 1usize
  } else if buf[0usize] == 43u8 {
    i = 1usize
  }
  if i >= n {
    return None
  }
  // Accumulate negatively so i64::MIN parses without overflowing.
  let mut acc: i64 = 0i64
  while i < n {
    let b = buf[i]
    if b < 48u8 || b > 57u8 {
      return None
    }
    let d = (b - 48u8) as i64
    if acc < -922337203685477580i64 || (acc == -922337203685477580i64 && d > 8i64) {
      return None
    }
    acc = acc * 10i64 - d
    i = i + 1usize
  }
  if neg {
    Some(acc)
  } else {
    if acc == (-9223372036854775807i64 - 1i64) {
      None
    } else {
      Some(0i64 - acc)
    }
  }
}
