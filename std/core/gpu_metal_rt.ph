// std/core/gpu_metal_rt.ph: Audited low-level adapter over pure-Phase runtime/phase_gfx_metal.ph.
// All extern "C" calls are strictly scoped inside unsafe { ... } blocks in std/core/.
// Public functions expose only safe slices and opaque generational i64 handles (zero raw pointers).

extern "C" {
  fn phase_gfx_metal_shader_load(
    metal_src: *u8,
    src_len: usize,
    kernel_name: *u8,
    name_len: usize
  ) -> i64;
  fn phase_gfx_metal_dispatch_rgb(
    shader: i64,
    uniforms_f32: *f32,
    uniforms_len: usize,
    out_rgb: *mut u8,
    out_rgb_len: usize,
    w: usize,
    h: usize
  ) -> i32;
  fn phase_gfx_metal_shader_free(shader: i64);
  fn phase_gfx_metal_live_allocs() -> i64;
  fn phase_gfx_metal_buf_alloc_f32(count: usize) -> i64;
  fn phase_gfx_metal_buf_free(buf: i64);
  fn phase_gfx_metal_buf_read_f32(buf: i64, out: *mut f32, count: usize) -> i32;
  fn phase_gfx_metal_begin_batch() -> i32;
  fn phase_gfx_metal_end_batch() -> i32;
  fn phase_gfx_metal_dispatch_f32(
    shader: i64,
    buf_handles: *i64,
    num_bufs: usize,
    uniforms_f32: *f32,
    uniforms_len: usize,
    w: usize,
    h: usize
  ) -> i32;
}

const GPU_MAX_SRC_BYTES: usize = 16777216usize
const GPU_MAX_NAME_BYTES: usize = 256usize
const GPU_MAX_DIM: usize = 16384usize
const GPU_MAX_BINDINGS: usize = 16usize
const GPU_MAX_INLINE_UNI_F32: usize = 1024usize
const GPU_USIZE_MAX: usize = 18446744073709551615usize

pub fn rt_metal_dims_valid(w: usize, h: usize) -> bool {
  w > 0usize && h > 0usize && w <= GPU_MAX_DIM && h <= GPU_MAX_DIM
}

pub fn rt_metal_rgb_len_ok(w: usize, h: usize, out_len: usize) -> bool {
  if !rt_metal_dims_valid(w, h) {
    return false
  }
  if w > GPU_USIZE_MAX / h {
    return false
  }
  let pix: usize = w * h
  if pix > GPU_USIZE_MAX / 3usize {
    return false
  }
  pix * 3usize <= out_len
}

pub fn rt_metal_f32_count_ok(count: usize) -> bool {
  count > 0usize && count <= GPU_USIZE_MAX / 4usize
}

pub fn rt_metal_live_allocs() -> i64 {
  let mut n: i64 = 0i64
  unsafe {
    n = phase_gfx_metal_live_allocs()
  }
  n
}

pub fn rt_metal_shader_load(src: &[u8], kernel_name: &[u8]) -> i64 {
  let slen: usize = src.len()
  let nlen: usize = kernel_name.len()
  if slen == 0usize || slen > GPU_MAX_SRC_BYTES {
    return -1i64
  }
  if nlen == 0usize || nlen > GPU_MAX_NAME_BYTES {
    return -1i64
  }
  let mut h: i64 = -1i64
  unsafe {
    h = phase_gfx_metal_shader_load(
      &src[0usize] as *u8,
      slen,
      &kernel_name[0usize] as *u8,
      nlen
    )
  }
  h
}

pub fn rt_metal_shader_load_str(src: str, kernel_name: str) -> i64 {
  let slen: usize = src.len()
  let nlen: usize = kernel_name.len()
  if slen == 0usize || slen > GPU_MAX_SRC_BYTES {
    return -1i64
  }
  if nlen == 0usize || nlen > GPU_MAX_NAME_BYTES {
    return -1i64
  }
  region sr {
    let mut sbuf = alloc<u8>(slen) in sr
    let mut nbuf = alloc<u8>(nlen) in sr
    for i in 0usize..slen {
      sbuf[i] = str_byte(src, i)
    }
    for j in 0usize..nlen {
      nbuf[j] = str_byte(kernel_name, j)
    }
    let mut h: i64 = -1i64
    unsafe {
      h = phase_gfx_metal_shader_load(
        &sbuf[0usize] as *u8,
        slen,
        &nbuf[0usize] as *u8,
        nlen
      )
    }
    h
  }
}

pub fn rt_metal_shader_free(shader: i64) {
  if shader <= 0i64 {
    return
  }
  unsafe {
    phase_gfx_metal_shader_free(shader)
  }
}

pub fn rt_metal_dispatch_rgb(
  shader: i64,
  uniforms: &[f32],
  out_rgb: &mut [u8],
  w: usize,
  h: usize
) -> i32 {
  if shader <= 0i64 {
    return -1i32
  }
  let olen: usize = out_rgb.len()
  if olen == 0usize || !rt_metal_rgb_len_ok(w, h, olen) {
    return -2i32
  }
  let ulen: usize = uniforms.len()
  if ulen > GPU_USIZE_MAX / 4usize {
    return -2i32
  }
  let mut rc: i32 = -2i32
  if ulen == 0usize {
    unsafe {
      rc = phase_gfx_metal_dispatch_rgb(
        shader,
        0usize as *f32,
        0usize,
        &mut out_rgb[0usize] as *mut u8,
        olen,
        w,
        h
      )
    }
  } else {
    unsafe {
      rc = phase_gfx_metal_dispatch_rgb(
        shader,
        &uniforms[0usize] as *f32,
        ulen,
        &mut out_rgb[0usize] as *mut u8,
        olen,
        w,
        h
      )
    }
  }
  rc
}

pub fn rt_metal_buf_alloc_f32(count: usize) -> i64 {
  if !rt_metal_f32_count_ok(count) {
    return -1i64
  }
  let mut h: i64 = -1i64
  unsafe {
    h = phase_gfx_metal_buf_alloc_f32(count)
  }
  h
}

pub fn rt_metal_buf_free(buf: i64) {
  if buf <= 0i64 {
    return
  }
  unsafe {
    phase_gfx_metal_buf_free(buf)
  }
}

pub fn rt_metal_buf_read_f32(buf: i64, out: &mut [f32]) -> i32 {
  if buf <= 0i64 {
    return -1i32
  }
  let count: usize = out.len()
  if !rt_metal_f32_count_ok(count) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = phase_gfx_metal_buf_read_f32(buf, &mut out[0usize] as *mut f32, count)
  }
  rc
}

pub fn rt_metal_buf_read_u32(buf: i64, out: &mut [u32]) -> i32 {
  if buf <= 0i64 {
    return -1i32
  }
  let count: usize = out.len()
  if !rt_metal_f32_count_ok(count) {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = phase_gfx_metal_buf_read_f32(buf, (&mut out[0usize] as *mut u32) as *mut f32, count)
  }
  rc
}

pub fn rt_metal_begin_batch() -> i32 {
  let mut rc: i32 = -1i32
  unsafe {
    rc = phase_gfx_metal_begin_batch()
  }
  rc
}

pub fn rt_metal_end_batch() -> i32 {
  let mut rc: i32 = -1i32
  unsafe {
    rc = phase_gfx_metal_end_batch()
  }
  rc
}

pub fn rt_metal_dispatch_f32(
  shader: i64,
  buf_handles: &[i64],
  uniforms: &[f32],
  w: usize,
  h: usize
) -> i32 {
  if shader <= 0i64 {
    return -1i32
  }
  let nbufs: usize = buf_handles.len()
  let ulen: usize = uniforms.len()
  if !rt_metal_dims_valid(w, h) || nbufs > GPU_MAX_BINDINGS || ulen > GPU_MAX_INLINE_UNI_F32 {
    return -2i32
  }
  let mut rc: i32 = -2i32
  if nbufs == 0usize && ulen == 0usize {
    unsafe {
      rc = phase_gfx_metal_dispatch_f32(shader, 0usize as *i64, 0usize, 0usize as *f32, 0usize, w, h)
    }
  } else if nbufs == 0usize {
    unsafe {
      rc = phase_gfx_metal_dispatch_f32(
        shader,
        0usize as *i64,
        0usize,
        &uniforms[0usize] as *f32,
        ulen,
        w,
        h
      )
    }
  } else if ulen == 0usize {
    unsafe {
      rc = phase_gfx_metal_dispatch_f32(
        shader,
        &buf_handles[0usize] as *i64,
        nbufs,
        0usize as *f32,
        0usize,
        w,
        h
      )
    }
  } else {
    unsafe {
      rc = phase_gfx_metal_dispatch_f32(
        shader,
        &buf_handles[0usize] as *i64,
        nbufs,
        &uniforms[0usize] as *f32,
        ulen,
        w,
        h
      )
    }
  }
  rc
}
