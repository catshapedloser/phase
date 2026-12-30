// Audited OS-boundary adapters for POSIX directory iteration (macOS ARM64 64-bit inode dirent:
// d_namlen u16 LE at offset 18, d_type u8 at offset 20, d_name at offset 21).
//
// Replaces unguarded opendir/readdir/closedir/memcpy calls in std/fs.ph and apps/phase_hist.
// Every extern "C" call is strictly confined to explicit `unsafe { ... }` blocks.
// Public signatures expose zero raw pointers (only opaque i64 handles and slices).

extern "C" {
  fn opendir(path: *u8) -> *mut u8;
  fn fdopendir(fd: i32) -> *mut u8;
  fn readdir(dir: *mut u8) -> *mut u8;
  fn closedir(dir: *mut u8) -> i32;
  fn mkdtemp(template: *mut u8) -> *mut u8;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn sysconf(name: i32) -> i64;
}

const RT_MAX_PATH: usize = 4096usize;
const RT_DIRENT_HDR_BYTES: usize = 22usize;
const RT_DIRENT_MAX_NAME: usize = 255usize;

fn copy_dir_path_cstr(path: &[u8], dst: &mut [u8]) -> bool {
  let n: usize = path.len()
  if n == 0usize || n >= RT_MAX_PATH || dst.len() < n + 1usize {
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

// Opens a directory stream and returns an opaque handle (> 0), or 0 on error.
pub fn rt_dir_open_bytes(path: &[u8]) -> i64 {
  let mut k = tensor<u8>[4096usize](0u8)
  if !copy_dir_path_cstr(path, k.as_flat_mut()) {
    return 0i64
  }
  let mut dp_addr: usize = 0usize
  unsafe {
    let dp: *mut u8 = opendir(&k[0usize] as *u8)
    dp_addr = dp as usize
  }
  dp_addr as i64
}

// Linux keeps the page size under 30. The Mac keeps another setting there, never a page size.
fn rt_dir_on_linux() -> bool {
  let page: i64 = sysconf(30i32)
  page == 4096i64 || page == 16384i64 || page == 65536i64
}

// Reads the next directory entry into out_name, out_len[0], and out_type[0].
// Returns:
//   1  when an entry was read
//   0  on end of directory
//  -1  on invalid handle or empty output slices
//  -2  if entry name exceeds out_name.len() or dirent max name length
pub fn rt_dir_next_entry(handle: i64, out_name: &mut [u8], out_len: &mut [usize], out_type: &mut [u8]) -> i32 {
  if handle <= 0i64 || out_len.len() == 0usize || out_type.len() == 0usize {
    return -1i32
  }
  out_len[0usize] = 0usize
  out_type[0usize] = 0u8
  let mut hdr = tensor<u8>[22usize](0u8)
  let mut ent_addr: usize = 0usize
  unsafe {
    let dp: *mut u8 = handle as *mut u8
    let ent: *mut u8 = readdir(dp)
    ent_addr = ent as usize
    if ent_addr != 0usize {
      let _m: *mut u8 = memcpy(&mut hdr[0usize] as *mut u8, ent as *u8, RT_DIRENT_HDR_BYTES)
    }
  }
  if ent_addr == 0usize {
    return 0i32
  }
  // The Mac gives the name's length, then the type, then the name. Linux gives the type, then a
  // name that ends in a zero byte. The type numbers are the same.
  let linux: bool = rt_dir_on_linux()
  let name_at: usize = if linux { 19usize } else { 21usize }
  out_type[0usize] = hdr[if linux { 18usize } else { 20usize }]
  let mut nlen: usize = (hdr[18usize] as usize) | ((hdr[19usize] as usize) << 8usize)
  if linux {
    let rec: usize = (hdr[16usize] as usize) | ((hdr[17usize] as usize) << 8usize)
    let room: usize = if rec > 19usize && rec <= 275usize { rec - 19usize } else { 256usize }
    let mut name = tensor<u8>[256usize](0u8)
    unsafe {
      let _m1: *mut u8 = memcpy(&mut name[0usize] as *mut u8, (ent_addr + name_at) as *u8, room)
    }
    nlen = 0usize
    while nlen < 256usize && name[nlen] != 0u8 {
      nlen = nlen + 1usize
    }
  }
  if nlen > RT_DIRENT_MAX_NAME || nlen > out_name.len() {
    return -2i32
  }
  if nlen > 0usize {
    unsafe {
      let name_ptr: *u8 = (ent_addr + name_at) as *u8
      let _m2: *mut u8 = memcpy(&mut out_name[0usize] as *mut u8, name_ptr, nlen)
    }
  }
  out_len[0usize] = nlen
  1i32
}

// Closes an opaque directory handle. Passing 0 returns 0; negative returns -1.
pub fn rt_dir_close(handle: i64) -> i32 {
  if handle == 0i64 {
    return 0i32
  }
  if handle < 0i64 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = closedir(handle as *mut u8)
  }
  rc
}

// Opens a directory stream from an open directory fd. Returns opaque handle (> 0), or 0 on error.
pub fn rt_dir_fdopen(fd: i32) -> i64 {
  if fd < 0i32 {
    return 0i64
  }
  let mut dp_addr: usize = 0usize
  unsafe {
    let dp: *mut u8 = fdopendir(fd)
    dp_addr = dp as usize
  }
  dp_addr as i64
}

// Creates a unique directory matching `template` (must end in "XXXXXX", no NULs, len in 6..4095).
// Copies the generated path back into `template`. Returns 0 on success, -1 on error.
pub fn rt_mkdtemp_path(template: &mut [u8]) -> i32 {
  let n: usize = template.len()
  if n < 6usize || n >= RT_MAX_PATH {
    return -1i32
  }
  for j in (n - 6usize)..n {
    if template[j] != 88u8 {
      return -1i32
    }
  }
  let mut k = tensor<u8>[4096usize](0u8)
  for i in 0usize..n {
    if template[i] == 0u8 {
      return -1i32
    }
    k[i] = template[i]
  }
  k[n] = 0u8
  let mut ok: bool = false
  unsafe {
    let res: *mut u8 = mkdtemp(&mut k[0usize] as *mut u8)
    ok = (res as usize) != 0usize
  }
  if !ok {
    return -1i32
  }
  for i in 0usize..n {
    template[i] = k[i]
  }
  0i32
}
