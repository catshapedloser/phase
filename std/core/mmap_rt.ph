// Audited OS-boundary adapters for read-only zero-copy POSIX mmap regions (macOS ARM64).
//
// Replaces raw mmap/munmap/memcpy/pointer-cast extern "C" calls in apps/phase_hist and
// large binary scanners. Every extern "C" call and pointer dereference is strictly
// confined to explicit `unsafe { ... }` blocks inside this module.
// Public signatures expose zero raw pointers (only opaque i64 pool/region handles,
// safe slices, offsets, and scalars).
//
// Handle encoding: ((gen << 12) | (slot_idx + 1)) as i64 for 1024 slots.
// Every close/free increments the slot generation and zeroes base/len so double-close,
// post-close reads/copies, and ABA handle reuse fail safely with 0/-1.

extern "C" {
  fn calloc(count: usize, size: usize) -> *mut u8;
  fn free(ptr: *mut u8) -> ();
  fn open(path: *u8, oflag: i32) -> i32;
  fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
  fn close(fd: i32) -> i32;
  fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
  fn munmap(addr: *mut u8, len: usize) -> i32;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

const MMAP_MAGIC: u64 = 0x50484D4D41505231u64; // "PHMMAPR1"
const MMAP_SLOTS: usize = 1024usize;
const MMAP_SLOT_MASK: u64 = 4095u64;
const MMAP_GEN_SHIFT: u64 = 12u64;
const MMAP_HDR_BYTES: usize = 16usize; // [0]=magic, [8]=next_gen
const MMAP_SLOT_BYTES: usize = 24usize; // [0]=base, [8]=len, [16]=gen (0=free)
const MMAP_TBL_BYTES: usize = 24592usize; // 16 + 1024 * 24

const MMAP_O_RDONLY: i32 = 0i32;
const MMAP_SEEK_END: i32 = 2i32;
const MMAP_PROT_READ: i32 = 1i32;
const MMAP_MAP_PRIVATE: i32 = 2i32;
const MMAP_MAX_PATH: usize = 4096usize;
const MMAP_FAILED: usize = 18446744073709551615usize;

fn tbl_rd_u64(addr: usize) -> u64 {
  let mut v: u64 = 0u64
  unsafe {
    v = *(addr as *u64)
  }
  v
}

fn tbl_wr_u64(addr: usize, v: u64) -> () {
  unsafe {
    *(addr as *mut u64) = v
  }
}

fn slot_addr(tbl: usize, slot_idx: usize) -> usize {
  tbl + MMAP_HDR_BYTES + slot_idx * MMAP_SLOT_BYTES
}

fn copy_path_nul(path: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = path.len()
  if n == 0usize || n >= MMAP_MAX_PATH || dst.len() < n + 1usize {
    return false
  }
  for i in 0usize..n {
    if path[i] == 0u8 {
      return false
    }
    dst[i] = path[i]
  }
  dst[n] = 0u8
  true
}

fn resolve_slot(pool: i64, h: i64, out_len: &mut [usize]) -> usize {
  if pool <= 0i64 || h <= 0i64 || out_len.len() < 1usize {
    return 0usize
  }
  let tbl: usize = pool as usize
  if tbl_rd_u64(tbl) != MMAP_MAGIC {
    return 0usize
  }
  let hu: u64 = h as u64
  let slot1: u64 = hu & MMAP_SLOT_MASK
  let gen: u64 = hu >> MMAP_GEN_SHIFT
  if slot1 == 0u64 || slot1 > (MMAP_SLOTS as u64) || gen == 0u64 {
    return 0usize
  }
  let sa: usize = slot_addr(tbl, (slot1 - 1u64) as usize)
  if tbl_rd_u64(sa + 16usize) != gen {
    return 0usize
  }
  let base: usize = tbl_rd_u64(sa) as usize
  let len: usize = tbl_rd_u64(sa + 8usize) as usize
  if base == 0usize || len == 0usize {
    return 0usize
  }
  out_len[0usize] = len
  base
}

// Allocates a new 1024-slot read-only mmap region pool. Returns handle > 0, or 0 on error.
pub fn rt_mmap_ro_pool_new() -> i64 {
  let mut raw: *mut u8 = 0usize as *mut u8
  unsafe {
    raw = calloc(1usize, MMAP_TBL_BYTES)
  }
  let tbl: usize = raw as usize
  if tbl == 0usize {
    return 0i64
  }
  tbl_wr_u64(tbl, MMAP_MAGIC)
  tbl_wr_u64(tbl + 8usize, 1u64)
  tbl as i64
}

// Unmaps any remaining active regions in `pool`, clears its magic, and frees the table.
pub fn rt_mmap_ro_pool_free(pool: i64) -> i32 {
  if pool <= 0i64 {
    return -1i32
  }
  let tbl: usize = pool as usize
  if tbl_rd_u64(tbl) != MMAP_MAGIC {
    return -1i32
  }
  for i in 0usize..MMAP_SLOTS {
    let sa: usize = slot_addr(tbl, i)
    let base: usize = tbl_rd_u64(sa) as usize
    let len: usize = tbl_rd_u64(sa + 8usize) as usize
    if base != 0usize && len != 0usize {
      unsafe {
        let _u: i32 = munmap(base as *mut u8, len)
      }
    }
    tbl_wr_u64(sa, 0u64)
    tbl_wr_u64(sa + 8usize, 0u64)
    tbl_wr_u64(sa + 16usize, 0u64)
  }
  tbl_wr_u64(tbl, 0u64)
  unsafe {
    free(tbl as *mut u8)
  }
  0i32
}

// Opens `path` read-only and maps the full non-empty file with PROT_READ | MAP_PRIVATE.
// Returns opaque region handle > 0, or 0 on missing/empty/error/full pool.
pub fn rt_mmap_ro_open(pool: i64, path: &[u8]) -> i64 {
  if pool <= 0i64 {
    return 0i64
  }
  let tbl: usize = pool as usize
  if tbl_rd_u64(tbl) != MMAP_MAGIC {
    return 0i64
  }
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_path_nul(path, k.as_flat_mut()) {
    return 0i64
  }
  let mut free_idx: i64 = -1i64
  for i in 0usize..MMAP_SLOTS {
    let sa: usize = slot_addr(tbl, i)
    if tbl_rd_u64(sa + 16usize) == 0u64 {
      free_idx = i as i64
      break
    }
  }
  if free_idx < 0i64 {
    return 0i64
  }
  let mut mapped: usize = 0usize
  let mut sz_u: usize = 0usize
  unsafe {
    let fd: i32 = open(&k[0usize] as *u8, MMAP_O_RDONLY)
    if fd < 0i32 {
      return 0i64
    }
    let sz: i64 = lseek(fd, 0i64, MMAP_SEEK_END)
    if sz <= 0i64 {
      let _c: i32 = close(fd)
      return 0i64
    }
    sz_u = sz as usize
    let p: *mut u8 = mmap(0usize as *mut u8, sz_u, MMAP_PROT_READ, MMAP_MAP_PRIVATE, fd, 0i64)
    let _c2: i32 = close(fd)
    mapped = p as usize
  }
  if mapped == 0usize || mapped == MMAP_FAILED {
    return 0i64
  }
  let gen: u64 = tbl_rd_u64(tbl + 8usize)
  let next_gen: u64 = if gen >= 2147483647u64 { 1u64 } else { gen + 1u64 }
  tbl_wr_u64(tbl + 8usize, next_gen)
  let sa: usize = slot_addr(tbl, free_idx as usize)
  tbl_wr_u64(sa, mapped as u64)
  tbl_wr_u64(sa + 8usize, sz_u as u64)
  tbl_wr_u64(sa + 16usize, gen)
  ((gen << MMAP_GEN_SHIFT) | ((free_idx as u64) + 1u64)) as i64
}

// Closes (munmaps) a region handle. Rejects stale/double-closed handles with -1.
pub fn rt_mmap_ro_close(pool: i64, h: i64) -> i32 {
  if pool <= 0i64 || h <= 0i64 {
    return -1i32
  }
  let tbl: usize = pool as usize
  if tbl_rd_u64(tbl) != MMAP_MAGIC {
    return -1i32
  }
  let hu: u64 = h as u64
  let slot1: u64 = hu & MMAP_SLOT_MASK
  let gen: u64 = hu >> MMAP_GEN_SHIFT
  if slot1 == 0u64 || slot1 > (MMAP_SLOTS as u64) || gen == 0u64 {
    return -1i32
  }
  let sa: usize = slot_addr(tbl, (slot1 - 1u64) as usize)
  if tbl_rd_u64(sa + 16usize) != gen {
    return -1i32
  }
  let base: usize = tbl_rd_u64(sa) as usize
  let len: usize = tbl_rd_u64(sa + 8usize) as usize
  let mut rc: i32 = -1i32
  if base != 0usize && len != 0usize {
    unsafe {
      rc = munmap(base as *mut u8, len)
    }
  }
  tbl_wr_u64(sa, 0u64)
  tbl_wr_u64(sa + 8usize, 0u64)
  tbl_wr_u64(sa + 16usize, 0u64)
  rc
}

pub fn rt_mmap_ro_len(pool: i64, h: i64) -> usize {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize {
    return 0usize
  }
  len_out[0usize]
}

pub fn rt_mmap_ro_u8(pool: i64, h: i64, off: usize) -> u8 {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off >= len_out[0usize] {
    return 0u8
  }
  let mut v: u8 = 0u8
  unsafe {
    v = *((base + off) as *u8)
  }
  v
}

pub fn rt_mmap_ro_u32_le(pool: i64, h: i64, off: usize) -> u32 {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off > len_out[0usize] || len_out[0usize] - off < 4usize {
    return 0u32
  }
  let mut b0: u32 = 0u32
  let mut b1: u32 = 0u32
  let mut b2: u32 = 0u32
  let mut b3: u32 = 0u32
  unsafe {
    let p: usize = base + off
    b0 = *(p as *u8) as u32
    b1 = *((p + 1usize) as *u8) as u32
    b2 = *((p + 2usize) as *u8) as u32
    b3 = *((p + 3usize) as *u8) as u32
  }
  b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
}

pub fn rt_mmap_ro_u32_be(pool: i64, h: i64, off: usize) -> u32 {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off > len_out[0usize] || len_out[0usize] - off < 4usize {
    return 0u32
  }
  let mut b0: u32 = 0u32
  let mut b1: u32 = 0u32
  let mut b2: u32 = 0u32
  let mut b3: u32 = 0u32
  unsafe {
    let p: usize = base + off
    b0 = *(p as *u8) as u32
    b1 = *((p + 1usize) as *u8) as u32
    b2 = *((p + 2usize) as *u8) as u32
    b3 = *((p + 3usize) as *u8) as u32
  }
  (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
}

pub fn rt_mmap_ro_u64_le(pool: i64, h: i64, off: usize) -> u64 {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off > len_out[0usize] || len_out[0usize] - off < 8usize {
    return 0u64
  }
  let mut v: u64 = 0u64
  unsafe {
    let p: usize = base + off
    let b0: u64 = *(p as *u8) as u64
    let b1: u64 = *((p + 1usize) as *u8) as u64
    let b2: u64 = *((p + 2usize) as *u8) as u64
    let b3: u64 = *((p + 3usize) as *u8) as u64
    let b4: u64 = *((p + 4usize) as *u8) as u64
    let b5: u64 = *((p + 5usize) as *u8) as u64
    let b6: u64 = *((p + 6usize) as *u8) as u64
    let b7: u64 = *((p + 7usize) as *u8) as u64
    v = b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64) | (b4 << 32u64) | (b5 << 40u64) | (b6 << 48u64) | (b7 << 56u64)
  }
  v
}

pub fn rt_mmap_ro_u64_be(pool: i64, h: i64, off: usize) -> u64 {
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off > len_out[0usize] || len_out[0usize] - off < 8usize {
    return 0u64
  }
  let mut v: u64 = 0u64
  unsafe {
    let p: usize = base + off
    let b0: u64 = *(p as *u8) as u64
    let b1: u64 = *((p + 1usize) as *u8) as u64
    let b2: u64 = *((p + 2usize) as *u8) as u64
    let b3: u64 = *((p + 3usize) as *u8) as u64
    let b4: u64 = *((p + 4usize) as *u8) as u64
    let b5: u64 = *((p + 5usize) as *u8) as u64
    let b6: u64 = *((p + 6usize) as *u8) as u64
    let b7: u64 = *((p + 7usize) as *u8) as u64
    v = (b0 << 56u64) | (b1 << 48u64) | (b2 << 40u64) | (b3 << 32u64) | (b4 << 24u64) | (b5 << 16u64) | (b6 << 8u64) | b7
  }
  v
}

// Copies `n` bytes from mapped region `h` at `src_off` into `dst[dst_off..dst_off+n]`.
// Returns 0 on success, -1 on invalid handle or out-of-bounds offset/length.
pub fn rt_mmap_ro_copy(pool: i64, h: i64, src_off: usize, dst: &mut [u8], dst_off: usize, n: usize) -> i32 {
  if n == 0usize {
    return 0i32
  }
  if dst_off > dst.len() || n > dst.len() - dst_off {
    return -1i32
  }
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || src_off > len_out[0usize] || n > len_out[0usize] - src_off {
    return -1i32
  }
  unsafe {
    let _m: *mut u8 = memcpy(&mut dst[dst_off] as *mut u8, (base + src_off) as *u8, n)
  }
  0i32
}

// Compares 20 bytes at mapped region offset `off` with `other[o_off..o_off+20]`.
pub fn rt_mmap_ro_eq20(pool: i64, h: i64, off: usize, other: &[u8], o_off: usize) -> bool {
  if o_off > other.len() || other.len() - o_off < 20usize {
    return false
  }
  let mut len_out = tensor<usize>[1usize](0usize)
  let base: usize = resolve_slot(pool, h, len_out.as_flat_mut())
  if base == 0usize || off > len_out[0usize] || len_out[0usize] - off < 20usize {
    return false
  }
  let mut eq: bool = true
  unsafe {
    let p: usize = base + off
    for k in 0usize..20usize {
      if *((p + k) as *u8) != other[o_off + k] {
        eq = false
        break
      }
    }
  }
  eq
}
