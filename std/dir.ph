// std/dir.ph: Safe POSIX directory iteration (0 unsafe, 0 extern "C", 0 raw pointers).
// Delegates OS boundary calls to audited adapters in std/core/posix_dir.ph.

use std::core::posix_dir::{rt_dir_open_bytes, rt_dir_fdopen, rt_dir_next_entry, rt_dir_close, rt_mkdtemp_path};

// Opens a directory stream from a UTF-8 byte-slice path.
// Returns an opaque handle (> 0), or 0 on invalid path / error.
pub fn dir_open(path: &[u8]) -> i64 {
  rt_dir_open_bytes(path)
}

// Opens a directory stream from a `str` path.
// Returns an opaque handle (> 0), or 0 on invalid path / error.
pub fn dir_open_str(path: str) -> i64 {
  let n: usize = path.len()
  if n == 0usize || n >= 4096usize {
    return 0i64
  }
  let mut buf = tensor<u8>[4096usize](0u8)
  for i in 0usize..n {
    let b: u8 = str_byte(path, i)
    if b == 0u8 {
      return 0i64
    }
    buf[i] = b
  }
  rt_dir_open_bytes(&buf[0usize..n])
}

// Reads the next directory entry name into `out`.
// Returns:
//  > 0  byte length of entry name written to `out`
//    0  end of directory
//   -1  invalid handle or empty output buffer
//   -2  entry name exceeds `out.len()`
pub fn dir_next_name(handle: i64, out: &mut [u8]) -> i64 {
  if handle <= 0i64 || out.len() == 0usize {
    return -1i64
  }
  let mut nlen = tensor<usize>[1usize](0usize)
  let mut dtype = tensor<u8>[1usize](0u8)
  let rc: i32 = rt_dir_next_entry(handle, out, nlen.as_flat_mut(), dtype.as_flat_mut())
  if rc == 1i32 {
    return nlen[0usize] as i64
  }
  rc as i64
}

// Reads the next directory entry into out_name, out_len[0], and out_type[0].
// Returns 1 on entry, 0 on EOF, -1 on invalid input, -2 if buffer too small.
pub fn dir_next_entry(handle: i64, out_name: &mut [u8], out_len: &mut [usize], out_type: &mut [u8]) -> i32 {
  rt_dir_next_entry(handle, out_name, out_len, out_type)
}

// Closes an opaque directory handle. Returns 0 on success, -1 on invalid handle/error.
pub fn dir_close(handle: i64) -> i32 {
  rt_dir_close(handle)
}

// Opens a directory stream from an open directory fd. Returns opaque handle (> 0), or 0 on error.
pub fn dir_fdopen(fd: i32) -> i64 {
  rt_dir_fdopen(fd)
}

// Creates a unique directory matching `template` (must end with "XXXXXX").
// Copies the generated path back into `template`. Returns 0 on success, -1 on error.
pub fn mkdtemp_path(template: &mut [u8]) -> i32 {
  rt_mkdtemp_path(template)
}
