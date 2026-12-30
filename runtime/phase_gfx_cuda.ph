#![no_prelude]
// Pure safe Phase Linux NVIDIA CUDA Driver API compute runtime.
// Matches the exact 8-parameter 1D f32 kernel ABI of runtime/phase_gfx_metal.ph:
//   phase_gfx_cuda_run_kernel_1d_f32(
//     ptx_src, src_len, kernel_name, name_len,
//     buf_ptrs, buf_is_mut, num_bufs, elem_count
//   ) -> i32
//
// Zero unsafe blocks, zero C files in runtime/, zero silent CPU fallback.
// Fail-closed under PHASE_NO_GPU=1 (returns -10) and on any CUDA driver error.
// Link on Linux with: -lcuda

const PCUDA_MAX_BINDINGS: usize = 16usize
const PCUDA_MAX_DIM: usize = 67108864usize
const PCUDA_BLOCK_X: u32 = 256u32

extern "C" {
  // POSIX libc
  fn calloc(count: usize, size: usize) -> *u8;
  fn free(ptr: *u8);
  fn memcpy(dst: *u8, src: *u8, n: usize) -> *u8;
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn getenv(name: *u8) -> *u8;

  // NVIDIA CUDA Driver API (libcuda.so.1)
  fn cuInit(flags: u32) -> i32;
  fn cuDeviceGet(device: *mut i32, ordinal: i32) -> i32;
  fn cuCtxCreate_v2(pctx: *mut *u8, flags: u32, dev: i32) -> i32;
  fn cuCtxDestroy_v2(ctx: *u8) -> i32;
  fn cuModuleLoadData(module: *mut *u8, image: *u8) -> i32;
  fn cuModuleUnload(module: *u8) -> i32;
  fn cuModuleGetFunction(hfunc: *mut *u8, hmod: *u8, name: *u8) -> i32;
  fn cuMemAlloc_v2(dptr: *mut u64, bytesize: usize) -> i32;
  fn cuMemFree_v2(dptr: u64) -> i32;
  fn cuMemcpyHtoD_v2(dst_device: u64, src_host: *u8, byte_count: usize) -> i32;
  fn cuMemcpyDtoH_v2(dst_host: *u8, src_device: u64, byte_count: usize) -> i32;
  fn cuLaunchKernel(
    f: *u8,
    grid_dim_x: u32, grid_dim_y: u32, grid_dim_z: u32,
    block_dim_x: u32, block_dim_y: u32, block_dim_z: u32,
    shared_mem_bytes: u32,
    hstream: *u8,
    kernel_params: *mut *u8,
    extra: *mut *u8
  ) -> i32;
  fn cuCtxSynchronize() -> i32;
}

fn pcuda_is_null(p: *u8) -> bool {
  (p as usize) == 0usize
}

fn pcuda_read_u8_raw(p: *u8, off: usize) -> u8 {
  let mut out: u8 = 0u8
  let _ = memcpy(&mut out as *u8, ((p as usize) + off) as *u8, 1usize)
  out
}

fn pcuda_read_ptr_raw(p: *u8, idx: usize) -> *u8 {
  let mut out: usize = 0usize
  let _ = memcpy(&mut out as *u8, ((p as usize) + idx * 8usize) as *u8, 8usize)
  out as *u8
}

fn pcuda_cstr(dst: &mut [u8], s: str) -> *u8 {
  let b = s.as_bytes()
  let mut i: usize = 0usize
  while i < b.len && i + 1usize < dst.len {
    dst[i] = b[i]
    i += 1usize
  }
  if dst.len > 0usize { dst[i] = 0u8 }
  &dst[0usize] as *u8
}

fn pcuda_write_stderr_str(s: str) {
  let b = s.as_bytes()
  if b.len > 0usize {
    let _ = write(2i32, &b[0usize] as *u8, b.len)
  }
}

fn pcuda_gpu_disabled() -> bool {
  let mut key: [u8; 16] = [0u8; 16]
  let val: *u8 = getenv(pcuda_cstr(&mut key, "PHASE_NO_GPU"))
  if pcuda_is_null(val) {
    return false
  }
  let b0: u8 = pcuda_read_u8_raw(val, 0usize)
  if b0 == 0u8 {
    return false
  }
  let b1: u8 = pcuda_read_u8_raw(val, 1usize)
  if b0 == 48u8 && b1 == 0u8 {
    return false
  }
  true
}

fn pcuda_copy_cstr(src: *u8, len: usize) -> *u8 {
  let buf: *u8 = calloc(len + 1usize, 1usize)
  if pcuda_is_null(buf) {
    return 0usize as *u8
  }
  if len > 0usize {
    let _ = memcpy(buf, src, len)
  }
  buf
}

fn pcuda_cleanup(
  dptrs: &[u64],
  num_alloc: usize,
  module: *u8,
  ctx: *u8
) {
  let mut i: usize = 0usize
  while i < num_alloc {
    if dptrs[i] != 0u64 {
      let _ = cuMemFree_v2(dptrs[i])
    }
    i += 1usize
  }
  if !pcuda_is_null(module) {
    let _ = cuModuleUnload(module)
  }
  if !pcuda_is_null(ctx) {
    let _ = cuCtxDestroy_v2(ctx)
  }
}

pub fn phase_gfx_cuda_available() -> i32 {
  if pcuda_gpu_disabled() {
    return -10i32
  }
  if cuInit(0u32) != 0i32 {
    return -13i32
  }
  let mut dev: i32 = 0i32
  if cuDeviceGet(&mut dev as *mut i32, 0i32) != 0i32 {
    return -13i32
  }
  0i32
}

pub fn phase_gfx_cuda_run_kernel_1d_f32(
  ptx_src: *u8,
  src_len: usize,
  kernel_name: *u8,
  name_len: usize,
  buf_ptrs: *u8,
  buf_is_mut: *u8,
  num_bufs: usize,
  elem_count: usize
) -> i32 {
  if pcuda_gpu_disabled() {
    pcuda_write_stderr_str("phase gpu error: CUDA GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  if num_bufs == 0usize || num_bufs > PCUDA_MAX_BINDINGS {
    pcuda_write_stderr_str("phase gpu error: invalid #gpu buffer count\n")
    return -11i32
  }
  if pcuda_is_null(ptx_src) || src_len == 0usize || pcuda_is_null(kernel_name) || name_len == 0usize {
    pcuda_write_stderr_str("phase gpu error: null or empty #gpu PTX/kernel name\n")
    return -11i32
  }
  if pcuda_is_null(buf_ptrs) || pcuda_is_null(buf_is_mut) {
    pcuda_write_stderr_str("phase gpu error: null #gpu buffer metadata\n")
    return -11i32
  }
  if elem_count > 4294967295usize || elem_count > PCUDA_MAX_DIM {
    pcuda_write_stderr_str("phase gpu error: #gpu elem_count exceeds CUDA 1D dispatch limit\n")
    return -12i32
  }
  if elem_count == 0usize {
    return 0i32
  }

  let ptx_z: *u8 = pcuda_copy_cstr(ptx_src, src_len)
  let name_z: *u8 = pcuda_copy_cstr(kernel_name, name_len)
  if pcuda_is_null(ptx_z) || pcuda_is_null(name_z) {
    if !pcuda_is_null(ptx_z) { free(ptx_z) }
    if !pcuda_is_null(name_z) { free(name_z) }
    pcuda_write_stderr_str("phase gpu error: out of host memory preparing CUDA kernel\n")
    return -14i32
  }

  if cuInit(0u32) != 0i32 {
    free(ptx_z)
    free(name_z)
    pcuda_write_stderr_str("phase gpu error: CUDA cuInit failed (no GPU driver)\n")
    return -13i32
  }
  let mut dev: i32 = 0i32
  if cuDeviceGet(&mut dev as *mut i32, 0i32) != 0i32 {
    free(ptx_z)
    free(name_z)
    pcuda_write_stderr_str("phase gpu error: CUDA cuDeviceGet(0) failed\n")
    return -13i32
  }
  let mut ctx: *u8 = 0usize as *u8
  if cuCtxCreate_v2(&mut ctx as *mut *u8, 0u32, dev) != 0i32 {
    free(ptx_z)
    free(name_z)
    pcuda_write_stderr_str("phase gpu error: CUDA cuCtxCreate_v2 failed\n")
    return -13i32
  }

  let mut module: *u8 = 0usize as *u8
  if cuModuleLoadData(&mut module as *mut *u8, ptx_z) != 0i32 {
    free(ptx_z)
    free(name_z)
    let mut empty_dptrs: [u64; 1] = [0u64; 1]
    pcuda_cleanup(&empty_dptrs, 0usize, 0usize as *u8, ctx)
    pcuda_write_stderr_str("phase gpu error: CUDA cuModuleLoadData failed\n")
    return -15i32
  }
  let mut hfunc: *u8 = 0usize as *u8
  let fn_rc: i32 = cuModuleGetFunction(&mut hfunc as *mut *u8, module, name_z)
  free(ptx_z)
  free(name_z)
  if fn_rc != 0i32 {
    let mut empty_dptrs: [u64; 1] = [0u64; 1]
    pcuda_cleanup(&empty_dptrs, 0usize, module, ctx)
    pcuda_write_stderr_str("phase gpu error: CUDA cuModuleGetFunction failed\n")
    return -15i32
  }

  let byte_len: usize = elem_count * 4usize
  let mut dptrs: [u64; 16] = [0u64; 16]
  let mut i: usize = 0usize
  while i < num_bufs {
    let host_p: *u8 = pcuda_read_ptr_raw(buf_ptrs, i)
    if pcuda_is_null(host_p) {
      pcuda_cleanup(&dptrs, i, module, ctx)
      pcuda_write_stderr_str("phase gpu error: null host buffer pointer\n")
      return -11i32
    }
    let mut dp: u64 = 0u64
    if cuMemAlloc_v2(&mut dp as *mut u64, byte_len) != 0i32 {
      pcuda_cleanup(&dptrs, i, module, ctx)
      pcuda_write_stderr_str("phase gpu error: CUDA cuMemAlloc_v2 failed\n")
      return -16i32
    }
    dptrs[i] = dp
    if cuMemcpyHtoD_v2(dp, host_p, byte_len) != 0i32 {
      pcuda_cleanup(&dptrs, i + 1usize, module, ctx)
      pcuda_write_stderr_str("phase gpu error: CUDA cuMemcpyHtoD_v2 failed\n")
      return -16i32
    }
    i += 1usize
  }

  // Build cuLaunchKernel parameter array: [&dptrs[0], ..., &dptrs[N-1], &elem_u64].
  let mut elem_u64: u64 = elem_count as u64
  let mut kparams: [*u8; 17] = [0usize as *u8; 17]
  i = 0usize
  while i < num_bufs {
    kparams[i] = ((&dptrs[0usize] as *u8 as usize) + i * 8usize) as *u8
    i += 1usize
  }
  kparams[num_bufs] = (&elem_u64) as *u8

  let grid_x: u32 = ((elem_count + (PCUDA_BLOCK_X as usize) - 1usize) / (PCUDA_BLOCK_X as usize)) as u32
  let launch_rc: i32 = cuLaunchKernel(
    hfunc,
    grid_x, 1u32, 1u32,
    PCUDA_BLOCK_X, 1u32, 1u32,
    0u32,
    0usize as *u8,
    &mut kparams[0usize] as *mut *u8,
    0usize as *mut *u8
  )
  if launch_rc != 0i32 {
    pcuda_cleanup(&dptrs, num_bufs, module, ctx)
    pcuda_write_stderr_str("phase gpu error: CUDA cuLaunchKernel failed\n")
    return -17i32
  }
  if cuCtxSynchronize() != 0i32 {
    pcuda_cleanup(&dptrs, num_bufs, module, ctx)
    pcuda_write_stderr_str("phase gpu error: CUDA cuCtxSynchronize failed\n")
    return -17i32
  }

  i = 0usize
  while i < num_bufs {
    if pcuda_read_u8_raw(buf_is_mut, i) != 0u8 {
      let host_p: *u8 = pcuda_read_ptr_raw(buf_ptrs, i)
      if cuMemcpyDtoH_v2(host_p, dptrs[i], byte_len) != 0i32 {
        pcuda_cleanup(&dptrs, num_bufs, module, ctx)
        pcuda_write_stderr_str("phase gpu error: CUDA cuMemcpyDtoH_v2 failed\n")
        return -18i32
      }
    }
    i += 1usize
  }

  pcuda_cleanup(&dptrs, num_bufs, module, ctx)
  0i32
}
