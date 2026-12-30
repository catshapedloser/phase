#![no_prelude]
// Mac only. MADV_ZERO clears private pages without loading untouched
// pages into RAM. Never let the kernel round into a neighbor's slice.
// Older systems and shared mappings can decline the request.
extern "C" {
  fn getpagesize() -> i32;
  fn madvise(addr: *mut u8, len: usize, advice: i32) -> i32;
}

fn clear_region(data: &mut [u8]) {
  let mut start: usize = 0
  if data.len >= 16384 {
    let size = getpagesize()
    if size > 0 {
      let page = size as usize
      let whole = data.len - data.len % page
      let address = &mut data[0] as *mut u8
      let madv_zero: i32 = 11
      if whole > 0 && (address as usize) % page == 0 && madvise(address, whole, madv_zero) == 0 {
        start = whole
      }
    }
  }
  // Always clear the last partial page, or the whole slice on error.
  for i in start..data.len { data[i] = 0 }
}
