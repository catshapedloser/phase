#![no_prelude]
// Linux only. Clears a big new block without loading untouched pages into RAM.
// Pages that are in memory are cleared by hand. The others were never touched,
// or were swapped out, and get MADV_DONTNEED: the kernel promises that private
// memory reads as zeros after it, so what they held before doesn't matter.
// If the kernel declines a call, those pages are cleared by hand too.
extern "C" {
  fn getpagesize() -> i32;
  fn mincore(addr: *mut u8, len: usize, vec: *mut u8) -> i32;
  fn madvise(addr: *mut u8, len: usize, advice: i32) -> i32;
  fn memset(dst: *mut u8, byte: i32, len: usize) -> *mut u8;
}

#noinline
fn clear_region(data: &mut [u8]) {
  if data.len < 1 { return }
  let base = (&mut data[0] as *mut u8) as usize
  let size = getpagesize()
  let page = if size > 0 { size as usize } else { 4096 }
  // Whole pages only: never let the kernel round into a neighbor's slice.
  let mut at = (page - base % page) % page
  if data.len < at + page {
    let _ = memset(base as *mut u8, 0, data.len)
    return
  }
  let _ = memset(base as *mut u8, 0, at)
  // Ask for 2 MB pages in very big blocks: a program that fills one then
  // stops 512 times less often. A refusal changes nothing but speed.
  if data.len >= 8388608 {
    let hugepage: i32 = 14
    let _ = madvise((base + at) as *mut u8, (data.len - at) / page * page, hugepage)
  }
  let mut seen = [0u8; 512]
  while data.len - at >= page {
    let left = (data.len - at) / page
    let pages = if left < 512 { left } else { 512 }
    let known = mincore((base + at) as *mut u8, pages * page, &mut seen[0] as *mut u8) == 0
    let mut i: usize = 0
    while i < pages {
      let used = seen[i] & 1
      let mut run: usize = 1
      while i + run < pages && (seen[(i + run) & 511] & 1) == used { run += 1 }
      let here = (base + at + i * page) as *mut u8
      let dontneed: i32 = 4
      if !known || used == 1 || madvise(here, run * page, dontneed) != 0 {
        let _ = memset(here, 0, run * page)
      }
      i += run
    }
    at += pages * page
  }
  let _ = memset((base + at) as *mut u8, 0, data.len - at)
}
