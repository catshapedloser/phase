// std/core/macos_win_rt.ph: Audited low-level adapter for macOS windowing, CoreGraphics 2D,
// CoreAudio, libobjc runtime, and UI-support POSIX calls.
// All extern "C" calls are strictly scoped inside unsafe { ... } blocks in std/core/.
// Public functions expose only safe slices and opaque i64 handles (zero raw pointers).

extern "C" {
  // Pure-Phase native Cocoa + IOSurface window ABI (apps/phase_ray3d/orb_window_macos.ph)
  fn orb_win_init(width: i32, height: i32, title_mode: i32) -> i32;
  fn orb_win_poll() -> i32;
  fn orb_win_keys() -> i64;
  fn orb_win_mouse_dx_milli() -> i64;
  fn orb_win_present_u32(pixels: *u32, width: i32, height: i32);
  fn orb_win_env_i64(key_id: i32, default_val: i64) -> i64;
  fn orb_win_set_title_utf8(title: *u8);
  fn orb_win_close();

  // CoreAudio AudioUnit API
  fn AudioComponentFindNext(in_comp: *u8, in_desc: *u8) -> *u8;
  fn AudioComponentInstanceDispose(unit: *u8) -> i32;
  fn AudioComponentInstanceNew(in_comp: *u8, out_inst: *mut *u8) -> i32;
  fn AudioUnitInitialize(unit: *u8) -> i32;
  fn AudioUnitRender(unit: *u8, flags: *mut u32, ts: *u8, bus: u32, frames: u32, io_data: *u8) -> i32;
  fn AudioUnitSetProperty(unit: *u8, prop: u32, scope: u32, elem: u32, data: *u8, size: u32) -> i32;
  fn AudioUnitUninitialize(unit: *u8) -> i32;

  // CoreGraphics 2D Canvas & Image API
  fn CGColorSpaceCreateDeviceRGB() -> *u8;
  fn CGColorSpaceRelease(cs: *u8);
  fn CGDataProviderCreateWithData(info: *u8, data: *u8, size: usize, release_data: *u8) -> *u8;
  fn CGDataProviderRelease(provider: *u8);
  fn CGImageCreate(
    w: usize,
    h: usize,
    bpc: usize,
    bpp: usize,
    bpr: usize,
    cs: *u8,
    bitmap_info: u32,
    provider: *u8,
    decode: *u8,
    should_interp: i32,
    intent: i32
  ) -> *u8;
  fn CGImageRelease(img: *u8);
  fn CGContextAddLineToPoint(ctx: *u8, x: f64, y: f64);
  fn CGContextBeginPath(ctx: *u8);
  fn CGContextDrawImage(ctx: *u8, x: f64, y: f64, w: f64, h: f64, img: *u8);
  fn CGContextFillRect(ctx: *u8, x: f64, y: f64, w: f64, h: f64);
  fn CGContextMoveToPoint(ctx: *u8, x: f64, y: f64);
  fn CGContextSetLineWidth(ctx: *u8, width: f64);
  fn CGContextSetRGBFillColor(ctx: *u8, r: f64, g: f64, b: f64, a: f64);
  fn CGContextSetRGBStrokeColor(ctx: *u8, r: f64, g: f64, b: f64, a: f64);
  fn CGContextStrokePath(ctx: *u8);

  // libobjc runtime & typed ARM64 objc_msgSend aliases
  fn objc_getClass(name: *u8) -> *u8;
  fn objc_allocateClassPair(superclass: *u8, name: *u8, extra_bytes: usize) -> *u8;
  fn objc_registerClassPair(cls: *u8);
  fn class_addMethod(cls: *u8, name: *u8, imp: *u8, types: *u8) -> i32;
  fn sel_registerName(name: *u8) -> *u8;
  fn objc_getAssociatedObject(obj: *u8, key: *u8) -> *u8;
  fn objc_setAssociatedObject(obj: *u8, key: *u8, val: *u8, policy: usize);
  fn oms_0(obj: *u8, sel: *u8) -> *u8;
  fn oms_0_ret_d(obj: *u8, sel: *u8) -> f64;
  fn oms_0_ret_i(obj: *u8, sel: *u8) -> i64;
  fn oms_1d(obj: *u8, sel: *u8, a0: f64) -> *u8;
  fn oms_1i(obj: *u8, sel: *u8, a0: i64) -> *u8;
  fn oms_1p(obj: *u8, sel: *u8, a0: *u8) -> *u8;
  fn oms_2p(obj: *u8, sel: *u8, a0: *u8, a1: *u8) -> *u8;
  fn oms_menu_item(obj: *u8, sel: *u8, title: *u8, action: *u8, key_eq: *u8) -> *u8;
  fn oms_rect_init(obj: *u8, sel: *u8, x: f64, y: f64, w: f64, h: f64) -> *u8;
  fn oms_win_init(
    obj: *u8,
    sel: *u8,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    style: i64,
    backing: i64,
    defer: i32
  ) -> *u8;
  fn oms_timer(
    cls: *u8,
    sel: *u8,
    interval: f64,
    target: *u8,
    action: *u8,
    user_info: *u8,
    repeats: i32
  ) -> *u8;

  // libSystem utilities
  fn calloc(count: usize, size: usize) -> *u8;
  fn free(ptr: *u8);
  fn clock_gettime_nsec_np(clock_id: i32) -> u64;
  fn dlopen(path: *u8, mode: i32) -> *u8;
  fn dlsym(handle: *u8, sym: *u8) -> *u8;
  fn getenv(name: *u8) -> *u8;
  fn setenv(name: *u8, value: *u8, overwrite: i32) -> i32;
  fn dispatch_semaphore_create(value: i64) -> *u8;
  fn dispatch_semaphore_wait(dsema: *u8, timeout: u64) -> i64;
  fn dispatch_semaphore_signal(dsema: *u8) -> i64;
  fn strlen(s: *u8) -> usize;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn open(path: *u8, oflag: i32) -> i32;
  fn creat(path: *u8, mode: i32) -> i32;
  fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
  fn write(fd: i32, buf: *u8, n: usize) -> isize;
  fn close(fd: i32) -> i32;
}

const WIN_MAX_DIM: i32 = 16384i32
const WIN_MAX_TITLE_BYTES: usize = 4096usize
const UI_MAX_CSTR_BYTES: usize = 4096usize
const UI_CLOCK_MONOTONIC: i32 = 6i32
const UI_USIZE_MAX: usize = 18446744073709551615usize
const UI_I64_MAX: i64 = 9223372036854775807i64
const UI_I64_MIN_DIV10: i64 = -922337203685477580i64
const UI_I64_MAX_DIV10: i64 = 922337203685477580i64
const UI_TBL_MAGIC: u64 = 5784952398916703537u64 // "PHUIBUF1"
const UI_TBL_SLOTS: usize = 64usize
const UI_TBL_HDR_BYTES: usize = 32usize
const UI_TBL_SLOT_BYTES: usize = 32usize
const UI_TBL_TOTAL_BYTES: usize = 2080usize // 32 + 64 * 32
const UI_TBL_GEN_MASK: u64 = 0x007FFFFFFFFFFFFFu64
const UI_DISPATCH_FOREVER: u64 = 18446744073709551615u64
const UI_BUF_MAX_BYTES: usize = 2147483648usize // 2 GiB cap

// ---------- Pure Phase Helpers (0 unsafe, 0 extern "C") ----------

fn cstr_bytes_valid(s: &[u8]) -> bool {
  let n: usize = s.len()
  if n == 0usize || n >= UI_MAX_CSTR_BYTES {
    return false
  }
  for i in 0usize..n {
    if s[i] == 0u8 {
      return false
    }
  }
  true
}

fn cstr_copy_nul(dst: &mut [u8], src: &[u8]) -> bool {
  let n: usize = src.len()
  if n == 0usize || n >= dst.len() || n >= UI_MAX_CSTR_BYTES {
    return false
  }
  for i in 0usize..n {
    if src[i] == 0u8 {
      return false
    }
    dst[i] = src[i]
  }
  dst[n] = 0u8
  true
}

fn buf_push_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < out.len() {
    out[pos] = b
    return pos + 1usize
  }
  pos
}

fn buf_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  for i in 0usize..n {
    if p >= out.len() {
      break
    }
    out[p] = str_byte(s, i)
    p += 1usize
  }
  p
}

fn buf_push_u64(out: &mut [u8], pos: usize, val: u64) -> usize {
  if val == 0u64 {
    return buf_push_byte(out, pos, 48u8)
  }
  let mut digs = tensor<u8>[24usize](0u8)
  let mut n: usize = 0usize
  let mut cur: u64 = val
  while cur > 0u64 && n < 24usize {
    digs[n] = (48u64 + (cur % 10u64)) as u8
    cur = cur / 10u64
    n += 1usize
  }
  let mut p: usize = pos
  while n > 0usize {
    n -= 1usize
    p = buf_push_byte(out, p, digs[n])
  }
  p
}

fn buf_push_i64(out: &mut [u8], pos: usize, val: i64) -> usize {
  if val < 0i64 {
    let p: usize = buf_push_byte(out, pos, 45u8)
    let mag: u64 = ((0i64 - (val + 1i64)) as u64) + 1u64
    return buf_push_u64(out, p, mag)
  }
  buf_push_u64(out, pos, val as u64)
}

fn buf_push_tenths(out: &mut [u8], pos: usize, val_x10: i64) -> usize {
  let mut p: usize = pos
  let mut mag: u64 = 0u64
  if val_x10 < 0i64 {
    p = buf_push_byte(out, p, 45u8)
    mag = ((0i64 - (val_x10 + 1i64)) as u64) + 1u64
  } else {
    mag = val_x10 as u64
  }
  p = buf_push_u64(out, p, mag / 10u64)
  p = buf_push_byte(out, p, 46u8)
  buf_push_byte(out, p, (48u64 + (mag % 10u64)) as u8)
}

pub fn rt_ui_sin_f64(x: f64) -> f64 {
  sin(x)
}

pub fn rt_ui_sqrt_f64(x: f64) -> f64 {
  sqrt(x)
}

pub fn rt_ui_str_len_bytes(s: &[u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if s[i] == 0u8 {
      return i
    }
  }
  n
}

pub fn rt_ui_copy_bytes(dst: &mut [u8], src: &[u8]) -> usize {
  let dlen: usize = dst.len()
  let slen: usize = src.len()
  let n: usize = if slen < dlen { slen } else { dlen }
  for i in 0usize..n {
    dst[i] = src[i]
  }
  n
}

pub fn rt_ui_parse_i64_bytes(s: &[u8], default_val: i64) -> i64 {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && (s[i] == 32u8 || s[i] == 9u8 || s[i] == 10u8 || s[i] == 13u8) {
    i += 1usize
  }
  if i >= n {
    return default_val
  }
  let mut neg: bool = false
  if s[i] == 45u8 {
    neg = true
    i += 1usize
  } else if s[i] == 43u8 {
    i += 1usize
  }
  if i >= n || s[i] < 48u8 || s[i] > 57u8 {
    return default_val
  }
  let mut acc: i64 = 0i64
  while i < n && s[i] >= 48u8 && s[i] <= 57u8 {
    let d: i64 = (s[i] - 48u8) as i64
    if neg {
      if acc < UI_I64_MIN_DIV10 || (acc == UI_I64_MIN_DIV10 && d > 8i64) {
        return default_val
      }
      acc = acc * 10i64 - d
    } else {
      if acc > UI_I64_MAX_DIV10 || (acc == UI_I64_MAX_DIV10 && d > 7i64) {
        return default_val
      }
      acc = acc * 10i64 + d
    }
    i += 1usize
  }
  acc
}

// ---------- Window Validation & Pure Helpers (0 unsafe, 0 framework links) ----------

pub fn rt_win_dims_valid(w: i32, h: i32) -> bool {
  w > 0i32 && h > 0i32 && w <= WIN_MAX_DIM && h <= WIN_MAX_DIM
}

pub fn rt_win_pixel_buf_ok(w: i32, h: i32, pixels_len: usize) -> bool {
  if !rt_win_dims_valid(w, h) {
    return false
  }
  let wu: usize = w as usize
  let hu: usize = h as usize
  if wu > UI_USIZE_MAX / hu {
    return false
  }
  wu * hu <= pixels_len
}

pub fn rt_win_keycode_to_bit(kc: u64) -> i64 {
  if kc == 13u64 || kc == 126u64 { return 1i64 }
  if kc == 1u64 || kc == 125u64 { return 2i64 }
  if kc == 0u64 { return 4i64 }
  if kc == 2u64 { return 8i64 }
  if kc == 12u64 || kc == 123u64 { return 16i64 }
  if kc == 14u64 || kc == 124u64 { return 32i64 }
  if kc == 49u64 { return 64i64 }
  if kc == 53u64 || kc == 7u64 { return 128i64 }
  if kc == 6u64 { return 256i64 }
  if kc == 46u64 { return 512i64 }
  if kc == 8u64 { return 1024i64 }
  0i64
}

pub fn rt_win_env_key_valid(key_id: i32) -> bool {
  key_id >= 0i32 && key_id <= 3i32
}

pub fn rt_win_format_hud(
  out: &mut [u8],
  title_mode: i32,
  width: i32,
  height: i32,
  fps_x10: i64,
  score: i64,
  orbs: i64,
  combo: i64,
  lives: i64,
  wave: i64
) -> i64 {
  if out.len() < 16usize || !rt_win_dims_valid(width, height) {
    return -1i64
  }
  let mut p: usize = 0usize
  p = buf_push_str(out, p, "Orb Chase 3D [")
  if title_mode == 1i32 {
    p = buf_push_str(out, p, "C++20")
  } else {
    p = buf_push_str(out, p, "Phase")
  }
  p = buf_push_str(out, p, "] ")
  p = buf_push_i64(out, p, width as i64)
  p = buf_push_byte(out, p, 120u8)
  p = buf_push_i64(out, p, height as i64)
  p = buf_push_str(out, p, " | ")
  p = buf_push_tenths(out, p, fps_x10)
  p = buf_push_str(out, p, " FPS | Wave ")
  p = buf_push_i64(out, p, wave)
  p = buf_push_str(out, p, " | Score ")
  p = buf_push_i64(out, p, score)
  p = buf_push_str(out, p, " | Orbs ")
  p = buf_push_i64(out, p, orbs)
  p = buf_push_str(out, p, " | Combo ")
  p = buf_push_i64(out, p, combo)
  p = buf_push_str(out, p, " | Lives ")
  p = buf_push_i64(out, p, lives)
  p as i64
}

// ---------- Window Runtime Adapters (orb_window_macos.ph C ABI) ----------

pub fn rt_win_init(w: i32, h: i32, title_mode: i32) -> i32 {
  if !rt_win_dims_valid(w, h) {
    return 0i32
  }
  if title_mode < 0i32 || title_mode > 1i32 {
    return 0i32
  }
  let mut ok: i32 = 0i32
  unsafe {
    ok = orb_win_init(w, h, title_mode)
  }
  ok
}

pub fn rt_win_poll() -> i32 {
  let mut open: i32 = 0i32
  unsafe {
    open = orb_win_poll()
  }
  open
}

pub fn rt_win_keys() -> i64 {
  let mut keys: i64 = 0i64
  unsafe {
    keys = orb_win_keys()
  }
  keys
}

pub fn rt_win_mouse_dx_milli() -> i64 {
  let mut dx: i64 = 0i64
  unsafe {
    dx = orb_win_mouse_dx_milli()
  }
  dx
}

pub fn rt_win_present_u32(pixels: &[u32], w: i32, h: i32) -> i32 {
  if !rt_win_pixel_buf_ok(w, h, pixels.len()) {
    return -1i32
  }
  unsafe {
    orb_win_present_u32(&pixels[0usize] as *u32, w, h)
  }
  0i32
}

pub fn rt_win_env_i64(key_id: i32, default_val: i64) -> i64 {
  if !rt_win_env_key_valid(key_id) {
    return default_val
  }
  let mut val: i64 = default_val
  unsafe {
    val = orb_win_env_i64(key_id, default_val)
  }
  val
}

pub fn rt_win_set_title_utf8(title: &[u8]) -> i32 {
  if !cstr_bytes_valid(title) {
    return -1i32
  }
  region tr {
    let mut cbuf = alloc<u8>(WIN_MAX_TITLE_BYTES) in tr
    if !cstr_copy_nul(cbuf, title) {
      return -1i32
    }
    unsafe {
      orb_win_set_title_utf8(&cbuf[0usize] as *u8)
    }
    0i32
  }
}

pub fn rt_win_close() {
  unsafe {
    orb_win_close()
  }
}

// ---------- CoreAudio Validation & Opaque-Handle Adapters ----------

pub fn rt_audio_handle_valid(handle: i64) -> bool {
  handle > 0i64
}

pub fn rt_audio_params_valid(sample_rate: f64, channels: u32, frames: u32) -> bool {
  sample_rate >= 8000.0 && sample_rate <= 384000.0 &&
    channels >= 1u32 && channels <= 32u32 &&
    frames >= 1u32 && frames <= 65536u32
}

pub fn rt_audio_open_output(comp_type: u32, comp_subtype: u32, comp_mfr: u32) -> i64 {
  if comp_type == 0u32 || comp_subtype == 0u32 {
    return 0i64
  }
  let mut desc = tensor<u32>[5usize](0u32)
  desc[0usize] = comp_type
  desc[1usize] = comp_subtype
  desc[2usize] = comp_mfr
  desc[3usize] = 0u32
  desc[4usize] = 0u32
  let mut unit_slot = tensor<usize>[1usize](0usize)
  let mut comp: *u8 = 0usize as *u8
  unsafe {
    comp = AudioComponentFindNext(0usize as *u8, &desc[0usize] as *u8)
  }
  if (comp as usize) == 0usize {
    return 0i64
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioComponentInstanceNew(comp, &mut unit_slot[0usize] as *mut *u8)
  }
  if st != 0i32 || unit_slot[0usize] == 0usize {
    return 0i64
  }
  unit_slot[0usize] as i64
}

pub fn rt_audio_init(unit_h: i64) -> i32 {
  if !rt_audio_handle_valid(unit_h) {
    return -1i32
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioUnitInitialize(unit_h as *u8)
  }
  st
}

pub fn rt_audio_uninit(unit_h: i64) -> i32 {
  if !rt_audio_handle_valid(unit_h) {
    return -1i32
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioUnitUninitialize(unit_h as *u8)
  }
  st
}

pub fn rt_audio_dispose(unit_h: i64) -> i32 {
  if !rt_audio_handle_valid(unit_h) {
    return -1i32
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioComponentInstanceDispose(unit_h as *u8)
  }
  st
}

pub fn rt_audio_set_property_bytes(
  unit_h: i64,
  prop: u32,
  scope: u32,
  elem: u32,
  data: &[u8]
) -> i32 {
  if !rt_audio_handle_valid(unit_h) {
    return -1i32
  }
  let sz: usize = data.len()
  if sz == 0usize || sz > 4294967295usize {
    return -1i32
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioUnitSetProperty(
      unit_h as *u8,
      prop,
      scope,
      elem,
      &data[0usize] as *u8,
      sz as u32
    )
  }
  st
}

pub fn rt_audio_render_bytes(
  unit_h: i64,
  flags_out: &mut [u32],
  ts_bytes: &[u8],
  bus: u32,
  frames: u32,
  io_data: &mut [u8]
) -> i32 {
  if !rt_audio_handle_valid(unit_h) || frames == 0u32 {
    return -1i32
  }
  if flags_out.len() < 1usize || ts_bytes.len() < 64usize || io_data.len() < 24usize {
    return -1i32
  }
  let mut st: i32 = -1i32
  unsafe {
    st = AudioUnitRender(
      unit_h as *u8,
      &mut flags_out[0usize] as *mut u32,
      &ts_bytes[0usize] as *u8,
      bus,
      frames,
      &mut io_data[0usize] as *mut u8
    )
  }
  st
}

// ---------- CoreGraphics 2D Canvas & Image Validation + Adapters ----------

pub fn rt_cg_ctx_valid(ctx_h: i64) -> bool {
  ctx_h > 0i64
}

pub fn rt_cg_image_size_valid(w: usize, h: usize, buf_len: usize) -> bool {
  if w == 0usize || h == 0usize || w > (WIN_MAX_DIM as usize) || h > (WIN_MAX_DIM as usize) {
    return false
  }
  if w > UI_USIZE_MAX / h {
    return false
  }
  let pix: usize = w * h
  if pix > UI_USIZE_MAX / 4usize {
    return false
  }
  pix * 4usize <= buf_len
}

pub fn rt_cg_fill_rect(ctx_h: i64, x: f64, y: f64, w: f64, h: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextFillRect(ctx_h as *u8, x, y, w, h)
  }
  0i32
}

pub fn rt_cg_set_rgb_fill(ctx_h: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextSetRGBFillColor(ctx_h as *u8, r, g, b, a)
  }
  0i32
}

pub fn rt_cg_set_rgb_stroke(ctx_h: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextSetRGBStrokeColor(ctx_h as *u8, r, g, b, a)
  }
  0i32
}

pub fn rt_cg_set_line_width(ctx_h: i64, width: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) || width < 0.0 {
    return -1i32
  }
  unsafe {
    CGContextSetLineWidth(ctx_h as *u8, width)
  }
  0i32
}

pub fn rt_cg_begin_path(ctx_h: i64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextBeginPath(ctx_h as *u8)
  }
  0i32
}

pub fn rt_cg_move_to(ctx_h: i64, x: f64, y: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextMoveToPoint(ctx_h as *u8, x, y)
  }
  0i32
}

pub fn rt_cg_line_to(ctx_h: i64, x: f64, y: f64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextAddLineToPoint(ctx_h as *u8, x, y)
  }
  0i32
}

pub fn rt_cg_stroke_path(ctx_h: i64) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  unsafe {
    CGContextStrokePath(ctx_h as *u8)
  }
  0i32
}

pub fn rt_cg_draw_rgba_image(
  ctx_h: i64,
  pixels: &[u8],
  img_w: usize,
  img_h: usize,
  bitmap_info: u32,
  dst_x: f64,
  dst_y: f64,
  dst_w: f64,
  dst_h: f64
) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  if !rt_cg_image_size_valid(img_w, img_h, pixels.len()) {
    return -2i32
  }
  let bpr: usize = img_w * 4usize
  let total: usize = bpr * img_h
  let mut cs: *u8 = 0usize as *u8
  unsafe {
    cs = CGColorSpaceCreateDeviceRGB()
  }
  if (cs as usize) == 0usize {
    return -3i32
  }
  let mut prov: *u8 = 0usize as *u8
  unsafe {
    prov = CGDataProviderCreateWithData(
      0usize as *u8,
      &pixels[0usize] as *u8,
      total,
      0usize as *u8
    )
  }
  if (prov as usize) == 0usize {
    unsafe {
      CGColorSpaceRelease(cs)
    }
    return -3i32
  }
  let mut img: *u8 = 0usize as *u8
  unsafe {
    img = CGImageCreate(
      img_w,
      img_h,
      8usize,
      32usize,
      bpr,
      cs,
      bitmap_info,
      prov,
      0usize as *u8,
      1i32,
      0i32
    )
  }
  if (img as usize) != 0usize {
    unsafe {
      CGContextDrawImage(ctx_h as *u8, dst_x, dst_y, dst_w, dst_h, img)
      CGImageRelease(img)
    }
  }
  unsafe {
    CGDataProviderRelease(prov)
    CGColorSpaceRelease(cs)
  }
  if (img as usize) == 0usize { -3i32 } else { 0i32 }
}

// ---------- libobjc / AppKit Opaque-Handle Adapters ----------

pub fn rt_objc_get_class(name: &[u8]) -> i64 {
  if !cstr_bytes_valid(name) {
    return 0i64
  }
  region cr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in cr
    if !cstr_copy_nul(b, name) {
      return 0i64
    }
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = objc_getClass(&b[0usize] as *u8)
    }
    h as i64
  }
}

pub fn rt_objc_sel(name: &[u8]) -> i64 {
  if !cstr_bytes_valid(name) {
    return 0i64
  }
  region sr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in sr
    if !cstr_copy_nul(b, name) {
      return 0i64
    }
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = sel_registerName(&b[0usize] as *u8)
    }
    h as i64
  }
}

pub fn rt_objc_allocate_class_pair(super_h: i64, name: &[u8], extra_bytes: usize) -> i64 {
  if super_h <= 0i64 || !cstr_bytes_valid(name) {
    return 0i64
  }
  region cr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in cr
    if !cstr_copy_nul(b, name) {
      return 0i64
    }
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = objc_allocateClassPair(super_h as *u8, &b[0usize] as *u8, extra_bytes)
    }
    h as i64
  }
}

pub fn rt_objc_register_class_pair(cls_h: i64) -> i32 {
  if cls_h <= 0i64 {
    return -1i32
  }
  unsafe {
    objc_registerClassPair(cls_h as *u8)
  }
  0i32
}

pub fn rt_objc_class_add_method(cls_h: i64, sel_h: i64, imp_h: i64, types: &[u8]) -> i32 {
  if cls_h <= 0i64 || sel_h <= 0i64 || imp_h <= 0i64 || !cstr_bytes_valid(types) {
    return 0i32
  }
  region tr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in tr
    if !cstr_copy_nul(b, types) {
      return 0i32
    }
    let mut ok: i32 = 0i32
    unsafe {
      ok = class_addMethod(cls_h as *u8, sel_h as *u8, imp_h as *u8, &b[0usize] as *u8)
    }
    ok
  }
}

pub fn rt_objc_get_assoc(obj_h: i64, key: usize) -> i64 {
  if obj_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = objc_getAssociatedObject(obj_h as *u8, key as *u8)
  }
  h as i64
}

pub fn rt_objc_set_assoc(obj_h: i64, key: usize, val_h: i64, policy: usize) -> i32 {
  if obj_h <= 0i64 {
    return -1i32
  }
  unsafe {
    objc_setAssociatedObject(obj_h as *u8, key as *u8, val_h as *u8, policy)
  }
  0i32
}

pub fn rt_objc_msg0(obj_h: i64, sel_h: i64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_0(obj_h as *u8, sel_h as *u8)
  }
  h as i64
}

pub fn rt_objc_msg0_i64(obj_h: i64, sel_h: i64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut v: i64 = 0i64
  unsafe {
    v = oms_0_ret_i(obj_h as *u8, sel_h as *u8)
  }
  v
}

pub fn rt_objc_msg0_f64(obj_h: i64, sel_h: i64) -> f64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0.0
  }
  let mut v: f64 = 0.0
  unsafe {
    v = oms_0_ret_d(obj_h as *u8, sel_h as *u8)
  }
  v
}

pub fn rt_objc_msg1_h(obj_h: i64, sel_h: i64, a0: i64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_1p(obj_h as *u8, sel_h as *u8, a0 as *u8)
  }
  h as i64
}

pub fn rt_objc_msg1_i64(obj_h: i64, sel_h: i64, a0: i64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_1i(obj_h as *u8, sel_h as *u8, a0)
  }
  h as i64
}

pub fn rt_objc_msg1_f64(obj_h: i64, sel_h: i64, a0: f64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_1d(obj_h as *u8, sel_h as *u8, a0)
  }
  h as i64
}

pub fn rt_objc_msg2_h(obj_h: i64, sel_h: i64, a0: i64, a1: i64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_2p(obj_h as *u8, sel_h as *u8, a0 as *u8, a1 as *u8)
  }
  h as i64
}

pub fn rt_objc_msg_menu_item(
  obj_h: i64,
  sel_h: i64,
  title_h: i64,
  action_sel: i64,
  key_eq_h: i64
) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut h: *u8 = 0usize as *u8
  unsafe {
    h = oms_menu_item(
      obj_h as *u8,
      sel_h as *u8,
      title_h as *u8,
      action_sel as *u8,
      key_eq_h as *u8
    )
  }
  h as i64
}

pub fn rt_objc_msg_rect_init(obj_h: i64, sel_h: i64, x: f64, y: f64, w: f64, h: f64) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut out: *u8 = 0usize as *u8
  unsafe {
    out = oms_rect_init(obj_h as *u8, sel_h as *u8, x, y, w, h)
  }
  out as i64
}

pub fn rt_objc_msg_win_init(
  obj_h: i64,
  sel_h: i64,
  x: f64,
  y: f64,
  w: f64,
  h: f64,
  style: i64,
  backing: i64,
  defer: i32
) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut out: *u8 = 0usize as *u8
  unsafe {
    out = oms_win_init(obj_h as *u8, sel_h as *u8, x, y, w, h, style, backing, defer)
  }
  out as i64
}

// ---------- libSystem UI Utilities ----------

pub fn rt_ui_monotonic_ns() -> u64 {
  let mut ns: u64 = 0u64
  unsafe {
    ns = clock_gettime_nsec_np(UI_CLOCK_MONOTONIC)
  }
  ns
}

pub fn rt_dlopen(path: &[u8], mode: i32) -> i64 {
  if !cstr_bytes_valid(path) {
    return 0i64
  }
  region dr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in dr
    if !cstr_copy_nul(b, path) {
      return 0i64
    }
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = dlopen(&b[0usize] as *u8, mode)
    }
    h as i64
  }
}

pub fn rt_dlsym(handle: i64, sym: &[u8]) -> i64 {
  if !cstr_bytes_valid(sym) {
    return 0i64
  }
  region sr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in sr
    if !cstr_copy_nul(b, sym) {
      return 0i64
    }
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = dlsym(handle as *u8, &b[0usize] as *u8)
    }
    h as i64
  }
}

pub fn rt_ui_env_get_bytes(name: &[u8], out: &mut [u8]) -> i64 {
  if !cstr_bytes_valid(name) {
    return -1i64
  }
  region er {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in er
    if !cstr_copy_nul(b, name) {
      return -1i64
    }
    let mut v: *u8 = 0usize as *u8
    unsafe {
      v = getenv(&b[0usize] as *u8)
    }
    if (v as usize) == 0usize {
      return -1i64
    }
    let mut vlen: usize = 0usize
    unsafe {
      vlen = strlen(v)
    }
    let cap: usize = out.len()
    let copy_n: usize = if vlen < cap { vlen } else { cap }
    if copy_n > 0usize {
      unsafe {
        let _ = memcpy(&mut out[0usize] as *mut u8, v, copy_n)
      }
    }
    copy_n as i64
  }
}

pub fn rt_ui_env_is_set(name: &[u8]) -> bool {
  if !cstr_bytes_valid(name) {
    return false
  }
  region er {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in er
    if !cstr_copy_nul(b, name) {
      return false
    }
    let mut v: *u8 = 0usize as *u8
    unsafe {
      v = getenv(&b[0usize] as *u8)
    }
    (v as usize) != 0usize
  }
}

pub fn rt_ui_read_cstr_bytes(addr_h: i64, out: &mut [u8]) -> i64 {
  if addr_h <= 0i64 {
    return -1i64
  }
  let mut vlen: usize = 0usize
  unsafe {
    vlen = strlen(addr_h as *u8)
  }
  let cap: usize = out.len()
  let copy_n: usize = if vlen < cap { vlen } else { cap }
  if copy_n > 0usize {
    unsafe {
      let _ = memcpy(&mut out[0usize] as *mut u8, addr_h as *u8, copy_n)
    }
  }
  copy_n as i64
}

pub fn rt_ui_read_f32_from_handle(addr_h: i64, out: &mut [f32]) -> i32 {
  if addr_h <= 0i64 {
    return -1i32
  }
  let count: usize = out.len()
  if count == 0usize || count > UI_USIZE_MAX / 4usize {
    return -1i32
  }
  unsafe {
    let _ = memcpy((&mut out[0usize] as *mut f32) as *mut u8, addr_h as *u8, count * 4usize)
  }
  0i32
}

pub fn rt_ui_write_f32_to_handle(addr_h: i64, src: &[f32]) -> i32 {
  if addr_h <= 0i64 {
    return -1i32
  }
  let count: usize = src.len()
  if count == 0usize || count > UI_USIZE_MAX / 4usize {
    return -1i32
  }
  unsafe {
    let _ = memcpy(addr_h as *mut u8, (&src[0usize] as *f32) as *u8, count * 4usize)
  }
  0i32
}

pub fn rt_ui_f32_buf_handle(buf: &[f32]) -> i64 {
  if buf.len() == 0usize {
    return 0i64
  }
  (&buf[0usize] as *f32) as i64
}

pub fn rt_ui_f64_le_bytes(v: f64, out: &mut [u8], off: usize) -> i32 {
  if off > out.len() || out.len() - off < 8usize {
    return -1i32
  }
  let box_v: [f64; 1] = [v; 1]
  unsafe {
    let _ = memcpy(&mut out[off] as *mut u8, (&box_v[0usize] as *f64) as *u8, 8usize)
  }
  0i32
}

pub fn rt_ui_f32_to_bits(x: f32) -> i32 {
  let src: [f32; 1] = [x; 1]
  let mut bits: i32 = 0i32
  unsafe {
    bits = *((&src[0usize] as *f32) as *i32)
  }
  bits
}

pub fn rt_ui_bits_to_f32(bits: i32) -> f32 {
  let src: [i32; 1] = [bits; 1]
  let mut v: f32 = 0.0f32
  unsafe {
    v = *((&src[0usize] as *i32) as *f32)
  }
  v
}

// ASan-safe generational slot table (64 slots, permanently allocated, never freed).
// Handle encoding: ((gen << 8) | ((slot_idx + 1) & 255)) as i64.
// Double-free, post-free len/read/write, and ABA handle reuse are genuinely rejected
// without ever dereferencing freed heap memory.
// Direct aligned slot-table loads/stores (*_tbl_*) use zero extern "C" calls so
// callers keep par for purity when passing the permanent table handle.

fn ui_tbl_slot_addr(tbl: usize, slot_idx: usize) -> usize {
  tbl + UI_TBL_HDR_BYTES + slot_idx * UI_TBL_SLOT_BYTES
}

fn ui_tbl_read_u64(addr: usize) -> u64 {
  let mut v: u64 = 0u64
  unsafe {
    v = *(addr as *u64)
  }
  v
}

fn ui_tbl_write_u64(addr: usize, v: u64) {
  unsafe {
    *(addr as *mut u64) = v
  }
}

fn ui_tbl_lock(tbl: usize) {
  let sem: usize = ui_tbl_read_u64(tbl + 8usize) as usize
  if sem != 0usize {
    unsafe {
      let _ = dispatch_semaphore_wait(sem as *u8, UI_DISPATCH_FOREVER)
    }
  }
}

fn ui_tbl_unlock(tbl: usize) {
  let sem: usize = ui_tbl_read_u64(tbl + 8usize) as usize
  if sem != 0usize {
    unsafe {
      let _ = dispatch_semaphore_signal(sem as *u8)
    }
  }
}

fn ui_tbl_parse_u64(p: *u8) -> u64 {
  if (p as usize) == 0usize {
    return 0u64
  }
  let mut n: usize = 0usize
  unsafe {
    n = strlen(p)
  }
  if n == 0usize || n > 20usize {
    return 0u64
  }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < n {
    let mut b: u8 = 0u8
    unsafe {
      b = *(((p as usize) + i) as *u8)
    }
    if b < 48u8 || b > 57u8 {
      return 0u64
    }
    acc = acc * 10u64 + ((b - 48u8) as u64)
    i += 1usize
  }
  acc
}

fn ui_tbl_env_key(dst: &mut [u8]) {
  // "__PH_UI_BUF_TBL"
  let k: str = "__PH_UI_BUF_TBL"
  let n: usize = k.len()
  for i in 0usize..n {
    dst[i] = str_byte(k, i)
  }
  dst[n] = 0u8
}

fn ui_tbl_get_existing() -> usize {
  let mut key = tensor<u8>[24usize](0u8)
  ui_tbl_env_key(key.as_flat_mut())
  let mut val_p: *u8 = 0usize as *u8
  unsafe {
    val_p = getenv(&key[0usize] as *u8)
  }
  let addr: usize = ui_tbl_parse_u64(val_p) as usize
  if addr == 0usize {
    return 0usize
  }
  if ui_tbl_read_u64(addr) != UI_TBL_MAGIC {
    return 0usize
  }
  addr
}

// Call on main thread before spawning parallel regions using ui_buf_tbl_* helpers.
fn ui_tbl_get_or_init() -> usize {
  let existing: usize = ui_tbl_get_existing()
  if existing != 0usize {
    return existing
  }
  let mut raw: *u8 = 0usize as *u8
  unsafe {
    raw = calloc(1usize, UI_TBL_TOTAL_BYTES)
  }
  let addr: usize = raw as usize
  if addr == 0usize {
    return 0usize
  }
  let mut sem: *u8 = 0usize as *u8
  unsafe {
    sem = dispatch_semaphore_create(1i64)
  }
  if (sem as usize) == 0usize {
    unsafe {
      free(raw)
    }
    return 0usize
  }
  ui_tbl_write_u64(addr, UI_TBL_MAGIC)
  ui_tbl_write_u64(addr + 8usize, (sem as usize) as u64)
  ui_tbl_write_u64(addr + 16usize, 1u64)
  ui_tbl_write_u64(addr + 24usize, 0u64)

  let mut key = tensor<u8>[24usize](0u8)
  ui_tbl_env_key(key.as_flat_mut())
  let mut vbuf = tensor<u8>[32usize](0u8)
  let vn: usize = buf_push_u64(vbuf.as_flat_mut(), 0usize, addr as u64)
  if vn < 32usize {
    vbuf[vn] = 0u8
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = setenv(&key[0usize] as *u8, &vbuf[0usize] as *u8, 1i32)
  }
  if rc != 0i32 {
    unsafe {
      free(raw)
    }
    return 0usize
  }
  addr
}

fn ui_buf_tbl_resolve_ptr(tbl_h: i64, h: i64, out_len: &mut [usize]) -> usize {
  if tbl_h <= 0i64 || h <= 0i64 || out_len.len() < 1usize {
    return 0usize
  }
  let tbl: usize = tbl_h as usize
  if ui_tbl_read_u64(tbl) != UI_TBL_MAGIC {
    return 0usize
  }
  let uh: u64 = h as u64
  let slot1: usize = (uh & 255u64) as usize
  let gen: u64 = uh >> 8u64
  if slot1 == 0usize || slot1 > UI_TBL_SLOTS || gen == 0u64 {
    return 0usize
  }
  let saddr: usize = ui_tbl_slot_addr(tbl, slot1 - 1usize)
  if ui_tbl_read_u64(saddr) == 0u64 || ui_tbl_read_u64(saddr + 8usize) != gen {
    return 0usize
  }
  let dptr: usize = ui_tbl_read_u64(saddr + 16usize) as usize
  let blen: usize = ui_tbl_read_u64(saddr + 24usize) as usize
  if dptr == 0usize || blen == 0usize {
    return 0usize
  }
  out_len[0usize] = blen
  dptr
}

pub fn rt_ui_buf_table_handle() -> i64 {
  ui_tbl_get_or_init() as i64
}

pub fn rt_ui_buf_live_allocs() -> i64 {
  let tbl: usize = ui_tbl_get_existing()
  if tbl == 0usize {
    return 0i64
  }
  ui_tbl_lock(tbl)
  let live: i64 = ui_tbl_read_u64(tbl + 24usize) as i64
  ui_tbl_unlock(tbl)
  live
}

pub fn rt_ui_buf_alloc_zero(count: usize, elem_sz: usize) -> i64 {
  if count == 0usize || elem_sz == 0usize {
    return 0i64
  }
  if count > UI_BUF_MAX_BYTES / elem_sz {
    return 0i64
  }
  let data_bytes: usize = count * elem_sz
  let tbl: usize = ui_tbl_get_or_init()
  if tbl == 0usize {
    return 0i64
  }
  ui_tbl_lock(tbl)
  let mut chosen: usize = UI_TBL_SLOTS
  let mut i: usize = 0usize
  while i < UI_TBL_SLOTS {
    let saddr: usize = ui_tbl_slot_addr(tbl, i)
    if ui_tbl_read_u64(saddr) == 0u64 {
      chosen = i
      break
    }
    i += 1usize
  }
  if chosen == UI_TBL_SLOTS {
    ui_tbl_unlock(tbl)
    return 0i64
  }
  let mut raw: *u8 = 0usize as *u8
  unsafe {
    raw = calloc(1usize, data_bytes)
  }
  if (raw as usize) == 0usize {
    ui_tbl_unlock(tbl)
    return 0i64
  }
  let cur_gen: u64 = ui_tbl_read_u64(tbl + 16usize) & UI_TBL_GEN_MASK
  let gen: u64 = if cur_gen == 0u64 { 1u64 } else { cur_gen }
  let nxt: u64 = if gen >= UI_TBL_GEN_MASK { 1u64 } else { gen + 1u64 }
  ui_tbl_write_u64(tbl + 16usize, nxt)

  let saddr: usize = ui_tbl_slot_addr(tbl, chosen)
  ui_tbl_write_u64(saddr + 8usize, gen)
  ui_tbl_write_u64(saddr + 16usize, (raw as usize) as u64)
  ui_tbl_write_u64(saddr + 24usize, data_bytes as u64)
  ui_tbl_write_u64(saddr, 1u64)

  let live: i64 = ui_tbl_read_u64(tbl + 24usize) as i64
  ui_tbl_write_u64(tbl + 24usize, (live + 1i64) as u64)
  ui_tbl_unlock(tbl)

  let slot1: u64 = ((chosen + 1usize) as u64) & 255u64
  ((gen << 8u64) | slot1) as i64
}

pub fn rt_ui_buf_free(h: i64) {
  if h <= 0i64 {
    return
  }
  let uh: u64 = h as u64
  let slot1: usize = (uh & 255u64) as usize
  let gen: u64 = uh >> 8u64
  if slot1 == 0usize || slot1 > UI_TBL_SLOTS || gen == 0u64 {
    return
  }
  let tbl: usize = ui_tbl_get_existing()
  if tbl == 0usize {
    return
  }
  ui_tbl_lock(tbl)
  let saddr: usize = ui_tbl_slot_addr(tbl, slot1 - 1usize)
  let in_use: u64 = ui_tbl_read_u64(saddr)
  let sgen: u64 = ui_tbl_read_u64(saddr + 8usize)
  if in_use != 0u64 && sgen == gen {
    let dptr: usize = ui_tbl_read_u64(saddr + 16usize) as usize
    ui_tbl_write_u64(saddr, 0u64)
    ui_tbl_write_u64(saddr + 8usize, 0u64)
    ui_tbl_write_u64(saddr + 16usize, 0u64)
    ui_tbl_write_u64(saddr + 24usize, 0u64)
    let live: i64 = ui_tbl_read_u64(tbl + 24usize) as i64
    ui_tbl_write_u64(tbl + 24usize, (live - 1i64) as u64)
    ui_tbl_unlock(tbl)
    if dptr != 0usize {
      unsafe {
        free(dptr as *u8)
      }
    }
    return
  }
  ui_tbl_unlock(tbl)
}

pub fn rt_ui_buf_len_bytes(h: i64) -> usize {
  let tbl: i64 = ui_tbl_get_existing() as i64
  let mut blen = tensor<usize>[1usize](0usize)
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl, h, blen.as_flat_mut())
  if dptr == 0usize {
    return 0usize
  }
  blen[0usize]
}

// Pure (0 extern "C") table-handle accessors for par for loops.
pub fn rt_ui_buf_tbl_get_f32_byte(tbl_h: i64, h: i64, byte_off: usize) -> f32 {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 3usize) != 0usize || blen[0usize] < 4usize || byte_off > blen[0usize] - 4usize {
    return 0.0f32
  }
  let mut v: f32 = 0.0f32
  unsafe {
    v = *((dptr + byte_off) as *f32)
  }
  v
}

pub fn rt_ui_buf_tbl_set_f32_byte(tbl_h: i64, h: i64, byte_off: usize, v: f32) {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 3usize) != 0usize || blen[0usize] < 4usize || byte_off > blen[0usize] - 4usize {
    return
  }
  unsafe {
    *((dptr + byte_off) as *mut f32) = v
  }
}

pub fn rt_ui_buf_tbl_get_u32_byte(tbl_h: i64, h: i64, byte_off: usize) -> u32 {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 3usize) != 0usize || blen[0usize] < 4usize || byte_off > blen[0usize] - 4usize {
    return 0u32
  }
  let mut v: u32 = 0u32
  unsafe {
    v = *((dptr + byte_off) as *u32)
  }
  v
}

pub fn rt_ui_buf_tbl_set_u32_byte(tbl_h: i64, h: i64, byte_off: usize, v: u32) {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 3usize) != 0usize || blen[0usize] < 4usize || byte_off > blen[0usize] - 4usize {
    return
  }
  unsafe {
    *((dptr + byte_off) as *mut u32) = v
  }
}

pub fn rt_ui_buf_tbl_get_u64_byte(tbl_h: i64, h: i64, byte_off: usize) -> u64 {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 7usize) != 0usize || blen[0usize] < 8usize || byte_off > blen[0usize] - 8usize {
    return 0u64
  }
  let mut v: u64 = 0u64
  unsafe {
    v = *((dptr + byte_off) as *u64)
  }
  v
}

pub fn rt_ui_buf_tbl_set_u64_byte(tbl_h: i64, h: i64, byte_off: usize, v: u64) {
  let mut blen = [0usize; 1]
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl_h, h, &mut blen)
  if dptr == 0usize || (byte_off & 7usize) != 0usize || blen[0usize] < 8usize || byte_off > blen[0usize] - 8usize {
    return
  }
  unsafe {
    *((dptr + byte_off) as *mut u64) = v
  }
}

pub fn rt_ui_buf_get_f32(h: i64, idx: usize) -> f32 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 4usize {
    return 0.0f32
  }
  rt_ui_buf_tbl_get_f32_byte(tbl, h, idx * 4usize)
}

pub fn rt_ui_buf_set_f32(h: i64, idx: usize, v: f32) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 4usize {
    return
  }
  rt_ui_buf_tbl_set_f32_byte(tbl, h, idx * 4usize, v)
}

pub fn rt_ui_buf_get_u32(h: i64, idx: usize) -> u32 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 4usize {
    return 0u32
  }
  rt_ui_buf_tbl_get_u32_byte(tbl, h, idx * 4usize)
}

pub fn rt_ui_buf_set_u32(h: i64, idx: usize, v: u32) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 4usize {
    return
  }
  rt_ui_buf_tbl_set_u32_byte(tbl, h, idx * 4usize, v)
}

pub fn rt_ui_buf_get_u64(h: i64, idx: usize) -> u64 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 8usize {
    return 0u64
  }
  rt_ui_buf_tbl_get_u64_byte(tbl, h, idx * 8usize)
}

pub fn rt_ui_buf_set_u64(h: i64, idx: usize, v: u64) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if idx > UI_BUF_MAX_BYTES / 8usize {
    return
  }
  rt_ui_buf_tbl_set_u64_byte(tbl, h, idx * 8usize, v)
}

pub fn rt_ui_buf_get_u64_at_f32(h: i64, f32_idx: usize) -> u64 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if f32_idx > UI_BUF_MAX_BYTES / 4usize {
    return 0u64
  }
  rt_ui_buf_tbl_get_u64_byte(tbl, h, f32_idx * 4usize)
}

pub fn rt_ui_buf_set_u64_at_f32(h: i64, f32_idx: usize, v: u64) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  if f32_idx > UI_BUF_MAX_BYTES / 4usize {
    return
  }
  rt_ui_buf_tbl_set_u64_byte(tbl, h, f32_idx * 4usize, v)
}

pub fn rt_ui_buf_get_usize_at_f32(h: i64, f32_idx: usize) -> usize {
  rt_ui_buf_get_u64_at_f32(h, f32_idx) as usize
}

pub fn rt_ui_buf_set_usize_at_f32(h: i64, f32_idx: usize, v: usize) {
  rt_ui_buf_set_u64_at_f32(h, f32_idx, v as u64)
}

pub fn rt_ui_buf_get_f32_byte(h: i64, byte_off: usize) -> f32 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_get_f32_byte(tbl, h, byte_off)
}

pub fn rt_ui_buf_set_f32_byte(h: i64, byte_off: usize, v: f32) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_set_f32_byte(tbl, h, byte_off, v)
}

pub fn rt_ui_buf_get_u32_byte(h: i64, byte_off: usize) -> u32 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_get_u32_byte(tbl, h, byte_off)
}

pub fn rt_ui_buf_set_u32_byte(h: i64, byte_off: usize, v: u32) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_set_u32_byte(tbl, h, byte_off, v)
}

pub fn rt_ui_buf_get_u64_byte(h: i64, byte_off: usize) -> u64 {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_get_u64_byte(tbl, h, byte_off)
}

pub fn rt_ui_buf_set_u64_byte(h: i64, byte_off: usize, v: u64) {
  let tbl: i64 = ui_tbl_get_existing() as i64
  rt_ui_buf_tbl_set_u64_byte(tbl, h, byte_off, v)
}

pub fn rt_cg_draw_buf_image(
  ctx_h: i64,
  buf_h: i64,
  byte_off: usize,
  img_w: usize,
  img_h: usize,
  bitmap_info: u32,
  dst_x: f64,
  dst_y: f64,
  dst_w: f64,
  dst_h: f64
) -> i32 {
  if !rt_cg_ctx_valid(ctx_h) {
    return -1i32
  }
  let tbl: i64 = ui_tbl_get_existing() as i64
  let mut blen_arr = tensor<usize>[1usize](0usize)
  let dptr: usize = ui_buf_tbl_resolve_ptr(tbl, buf_h, blen_arr.as_flat_mut())
  if dptr == 0usize {
    return -2i32
  }
  let blen: usize = blen_arr[0usize]
  if byte_off > blen {
    return -2i32
  }
  let avail: usize = blen - byte_off
  if !rt_cg_image_size_valid(img_w, img_h, avail) {
    return -2i32
  }
  let bpr: usize = img_w * 4usize
  let total: usize = bpr * img_h
  let data_addr: usize = dptr + byte_off
  let mut cs: *u8 = 0usize as *u8
  unsafe {
    cs = CGColorSpaceCreateDeviceRGB()
  }
  if (cs as usize) == 0usize {
    return -3i32
  }
  let mut prov: *u8 = 0usize as *u8
  unsafe {
    prov = CGDataProviderCreateWithData(
      0usize as *u8,
      data_addr as *u8,
      total,
      0usize as *u8
    )
  }
  if (prov as usize) == 0usize {
    unsafe {
      CGColorSpaceRelease(cs)
    }
    return -3i32
  }
  let mut img: *u8 = 0usize as *u8
  unsafe {
    img = CGImageCreate(
      img_w,
      img_h,
      8usize,
      32usize,
      bpr,
      cs,
      bitmap_info,
      prov,
      0usize as *u8,
      1i32,
      0i32
    )
  }
  if (img as usize) != 0usize {
    unsafe {
      CGContextDrawImage(ctx_h as *u8, dst_x, dst_y, dst_w, dst_h, img)
      CGImageRelease(img)
    }
  }
  unsafe {
    CGDataProviderRelease(prov)
    CGColorSpaceRelease(cs)
  }
  if (img as usize) == 0usize { -3i32 } else { 0i32 }
}

pub fn rt_objc_msg_timer(
  cls_h: i64,
  sel_h: i64,
  interval: f64,
  target_h: i64,
  action_sel: i64,
  user_info_h: i64,
  repeats: i32
) -> i64 {
  if cls_h <= 0i64 || sel_h <= 0i64 || target_h <= 0i64 || action_sel <= 0i64 {
    return 0i64
  }
  let mut out: *u8 = 0usize as *u8
  unsafe {
    out = oms_timer(
      cls_h as *u8,
      sel_h as *u8,
      interval,
      target_h as *u8,
      action_sel as *u8,
      user_info_h as *u8,
      repeats
    )
  }
  out as i64
}

pub fn rt_objc_msg1_cstr(obj_h: i64, sel_h: i64, text: &[u8]) -> i64 {
  if obj_h <= 0i64 || sel_h <= 0i64 {
    return 0i64
  }
  let mut tlen: usize = rt_ui_str_len_bytes(text)
  if tlen >= UI_MAX_CSTR_BYTES {
    return 0i64
  }
  region cr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in cr
    for i in 0usize..tlen {
      b[i] = text[i]
    }
    b[tlen] = 0u8
    let mut h: *u8 = 0usize as *u8
    unsafe {
      h = oms_1p(obj_h as *u8, sel_h as *u8, &b[0usize] as *u8)
    }
    h as i64
  }
}

pub fn rt_ui_fd_open_ro(path: &[u8]) -> i32 {
  if !cstr_bytes_valid(path) {
    return -1i32
  }
  region pr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in pr
    if !cstr_copy_nul(b, path) {
      return -1i32
    }
    let mut fd: i32 = -1i32
    unsafe {
      fd = open(&b[0usize] as *u8, 0i32)
    }
    fd
  }
}

pub fn rt_ui_fd_create(path: &[u8], mode: i32) -> i32 {
  if !cstr_bytes_valid(path) || mode < 0i32 || mode > 511i32 {
    return -1i32
  }
  region pr {
    let mut b = alloc<u8>(UI_MAX_CSTR_BYTES) in pr
    if !cstr_copy_nul(b, path) {
      return -1i32
    }
    let mut fd: i32 = -1i32
    unsafe {
      fd = creat(&b[0usize] as *u8, mode)
    }
    fd
  }
}

pub fn rt_ui_fd_read(fd: i32, out: &mut [u8]) -> i64 {
  if fd < 0i32 {
    return -1i64
  }
  let n: usize = out.len()
  if n == 0usize {
    return 0i64
  }
  let mut got: isize = -1isize
  unsafe {
    got = read(fd, &mut out[0usize] as *mut u8, n)
  }
  got as i64
}

pub fn rt_ui_fd_write(fd: i32, data: &[u8]) -> i64 {
  if fd < 0i32 {
    return -1i64
  }
  let n: usize = data.len()
  if n == 0usize {
    return 0i64
  }
  let mut wrote: isize = -1isize
  unsafe {
    wrote = write(fd, &data[0usize] as *u8, n)
  }
  wrote as i64
}

pub fn rt_ui_fd_close(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = close(fd)
  }
  rc
}
