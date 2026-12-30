#![no_prelude]
// Pure safe Phase native Linux NVIDIA CUDA Driver API compute runtime.
// Replaces any C/CUDA SDK dependency with 0 unsafe blocks, 0 unproven contracts,
// 0 C stdio, 0 phase_rt.c deps, and 0 nvcc/libcudart/CUDA-header dependencies.
//
// Links directly against the system NVIDIA driver library (-lcuda / libcuda.so.1)
// and exports the 8-argument C ABI matching runtime/phase_gfx_metal.ph:
//   - phase_gpu_cuda_run_kernel_1d_f32
//
// PTX kernel ABI convention (1..=16 f32 slice buffers + trailing u32 element count):
//   .visible .entry <kernel_name>(
//     .param .u64 p0, ..., .param .u64 p_{num_bufs-1}, .param .u32 _len
//   )

extern "C" {
  // libc / POSIX
  fn calloc(count: usize, size: usize) -> *u8;
  fn free(ptr: *u8);
  fn memcpy(dst: *u8, src: *u8, n: usize) -> *u8;
  fn write(fd: i32, buf: *u8, nbyte: usize) -> i64;
  fn getenv(name: *u8) -> *u8;

  // NVIDIA CUDA Driver API (libcuda.so.1, SysV x86-64 / AAPCS64 ABI)
  fn cuInit(flags: u32) -> i32;
  fn cuDeviceGet(device: *mut i32, ordinal: i32) -> i32;
  fn cuCtxGetCurrent(pctx: *mut u64) -> i32;
  fn cuCtxSetCurrent(ctx: u64) -> i32;
  fn cuDevicePrimaryCtxRetain(pctx: *mut u64, dev: i32) -> i32;
  fn cuCtxSynchronize() -> i32;
  fn cuModuleLoadData(module: *mut u64, image: *u8) -> i32;
  fn cuModuleUnload(module: u64) -> i32;
  fn cuModuleGetFunction(hfunc: *mut u64, hmod: u64, name: *u8) -> i32;
  fn cuMemAlloc_v2(dptr: *mut u64, bytesize: usize) -> i32;
  fn cuMemFree_v2(dptr: u64) -> i32;
  fn cuMemcpyHtoD_v2(dst_dev: u64, src_host: *u8, byte_count: usize) -> i32;
  fn cuMemcpyDtoH_v2(dst_host: *u8, src_dev: u64, byte_count: usize) -> i32;
  fn cuLaunchKernel(
    f: u64,
    grid_dim_x: u32,
    grid_dim_y: u32,
    grid_dim_z: u32,
    block_dim_x: u32,
    block_dim_y: u32,
    block_dim_z: u32,
    shared_mem_bytes: u32,
    hstream: u64,
    kernel_params: *u8,
    extra: *u8
  ) -> i32;
}

const PCUDA_MAX_BINDINGS: usize = 16usize
const PCUDA_MAX_SRC_BYTES: usize = 16777216usize
const PCUDA_MAX_NAME_BYTES: usize = 256usize
const PCUDA_MAX_ELEMS: usize = 268435456usize
const PCUDA_BLOCK_X: usize = 256usize

fn pcuda_is_null(p: *u8) -> bool {
  (p as usize) == 0usize
}

fn pcuda_write_stderr_str(s: str) {
  let n: usize = s.len()
  let mut buf: [u8; 128] = [0u8; 128]
  let mut off: usize = 0usize
  while off < n {
    let mut chunk: usize = n - off
    if chunk > 128usize {
      chunk = 128usize
    }
    let mut i: usize = 0usize
    while i < chunk {
      buf[i] = str_byte(s, off + i)
      i += 1usize
    }
    let _ = write(2i32, &buf[0usize] as *u8, chunk)
    off += chunk
  }
}

fn pcuda_read_u8_raw(base: *u8, idx: usize) -> u8 {
  let mut b: [u8; 1] = [0u8; 1]
  let src: *u8 = ((base as usize) + idx) as *u8
  let _ = memcpy(&mut b[0usize] as *u8, src, 1usize)
  b[0usize]
}

fn pcuda_read_u64_at(base: *u8, idx: usize) -> u64 {
  let mut v: [u64; 1] = [0u64; 1]
  let src: *u8 = ((base as usize) + idx * 8usize) as *u8
  let _ = memcpy(((&mut v[0usize] as *mut u64) as usize) as *u8, src, 8usize)
  v[0usize]
}

fn pcuda_gpu_disabled() -> bool {
  let mut key: [u8; 13] = [0u8; 13]
  let ks: str = "PHASE_NO_GPU"
  let mut i: usize = 0usize
  while i < 12usize {
    key[i] = str_byte(ks, i)
    i += 1usize
  }
  let val: *u8 = getenv(&key[0usize] as *u8)
  if pcuda_is_null(val) {
    return false
  }
  let c0: u8 = pcuda_read_u8_raw(val, 0usize)
  if c0 == 0u8 || c0 == 48u8 {
    return false
  }
  // Treat "1", "true", "yes", "on" (or any non-"0" non-empty value) as disabled
  // except explicit "false"/"no"/"off".
  if c0 == 70u8 || c0 == 102u8 || c0 == 78u8 || c0 == 110u8 {
    return false
  }
  true
}

pub fn phase_gpu_cuda_run_kernel_1d_f32(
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
  if pcuda_is_null(buf_ptrs) || pcuda_is_null(buf_is_mut) {
    pcuda_write_stderr_str("phase gpu error: null #gpu buffer metadata\n")
    return -11i32
  }
  if pcuda_is_null(ptx_src) || src_len == 0usize || src_len > PCUDA_MAX_SRC_BYTES {
    pcuda_write_stderr_str("phase gpu error: invalid PTX source length\n")
    return -11i32
  }
  if pcuda_is_null(kernel_name) || name_len == 0usize || name_len > PCUDA_MAX_NAME_BYTES {
    pcuda_write_stderr_str("phase gpu error: invalid #gpu kernel name length\n")
    return -11i32
  }
  if elem_count > PCUDA_MAX_ELEMS {
    pcuda_write_stderr_str("phase gpu error: #gpu elem_count exceeds CUDA 1D dispatch limit\n")
    return -12i32
  }

  let mut cur_ctx: [u64; 1] = [0u64; 1]
  let cur_rc: i32 = cuCtxGetCurrent(&mut cur_ctx[0usize] as *mut u64)
  if cur_rc != 0i32 || cur_ctx[0usize] == 0u64 {
    let init_rc: i32 = cuInit(0u32)
    if init_rc != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA driver init failed (no GPU)\n")
      return -13i32
    }

    let mut dev: [i32; 1] = [0i32; 1]
    if cuDeviceGet(&mut dev[0usize] as *mut i32, 0i32) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: no CUDA GPU device available\n")
      return -13i32
    }

    let mut pctx: [u64; 1] = [0u64; 1]
    if cuDevicePrimaryCtxRetain(&mut pctx[0usize] as *mut u64, dev[0usize]) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA primary context retain failed\n")
      return -13i32
    }

    if cuCtxSetCurrent(pctx[0usize]) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA context bind failed\n")
      return -13i32
    }
  }

  // Null-terminate PTX source and kernel name safely.
  let ptx_z: *u8 = calloc(src_len + 1usize, 1usize)
  if pcuda_is_null(ptx_z) {
    pcuda_write_stderr_str("phase gpu error: PTX staging allocation failed\n")
    return -14i32
  }
  let _ = memcpy(ptx_z, ptx_src, src_len)

  let mut name_z: [u8; 257] = [0u8; 257]
  let _ = memcpy(&mut name_z[0usize] as *u8, kernel_name, name_len)
  name_z[name_len] = 0u8

  let mut module: [u64; 1] = [0u64; 1]
  if cuModuleLoadData(&mut module[0usize] as *mut u64, ptx_z) != 0i32 {
    free(ptx_z)
    pcuda_write_stderr_str("phase gpu error: CUDA PTX JIT compilation failed\n")
    return -13i32
  }
  free(ptx_z)

  let mut func: [u64; 1] = [0u64; 1]
  if cuModuleGetFunction(&mut func[0usize] as *mut u64, module[0usize], &name_z[0usize] as *u8) != 0i32 {
    let _ = cuModuleUnload(module[0usize])
    pcuda_write_stderr_str("phase gpu error: CUDA kernel entry point not found\n")
    return -13i32
  }

  if elem_count == 0usize {
    let _ = cuModuleUnload(module[0usize])
    return 0i32
  }

  let byte_len: usize = elem_count * 4usize
  let mut dev_ptrs: [u64; 16] = [0u64; 16]
  let mut alloced: usize = 0usize
  let mut rc: i32 = 0i32

  while alloced < num_bufs {
    let mut dptr: [u64; 1] = [0u64; 1]
    if cuMemAlloc_v2(&mut dptr[0usize] as *mut u64, byte_len) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA device buffer allocation failed\n")
      rc = -14i32
      break
    }
    dev_ptrs[alloced] = dptr[0usize]
    let host_addr: usize = pcuda_read_u64_at(buf_ptrs, alloced) as usize
    if host_addr == 0usize {
      pcuda_write_stderr_str("phase gpu error: null #gpu slice pointer\n")
      alloced += 1usize
      rc = -14i32
      break
    }
    let hrc: i32 = cuMemcpyHtoD_v2(dev_ptrs[alloced], host_addr as *u8, byte_len)
    alloced += 1usize
    if hrc != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA host-to-device upload failed\n")
      rc = -15i32
      break
    }
  }

  if rc == 0i32 {
    let mut len_u32: [u32; 1] = [elem_count as u32; 1]
    let mut kparams: [usize; 17] = [0usize; 17]
    let dp_base: usize = (&dev_ptrs[0usize] as *u64) as usize
    let mut pi: usize = 0usize
    while pi < num_bufs {
      kparams[pi] = dp_base + pi * 8usize
      pi += 1usize
    }
    kparams[num_bufs] = (&len_u32[0usize] as *u32) as usize

    let grid_x: u32 = ((elem_count + PCUDA_BLOCK_X - 1usize) / PCUDA_BLOCK_X) as u32
    let lrc: i32 = cuLaunchKernel(
      func[0usize],
      grid_x, 1u32, 1u32,
      PCUDA_BLOCK_X as u32, 1u32, 1u32,
      0u32,
      0u64,
      ((&kparams[0usize] as *usize) as usize) as *u8,
      0usize as *u8
    )
    if lrc != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA kernel launch failed\n")
      rc = -16i32
    } else if cuCtxSynchronize() != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA kernel execution failed\n")
      rc = -16i32
    }
  }

  if rc == 0i32 {
    let mut ri: usize = 0usize
    while ri < num_bufs {
      if pcuda_read_u8_raw(buf_is_mut, ri) != 0u8 {
        let host_addr: usize = pcuda_read_u64_at(buf_ptrs, ri) as usize
        let drc: i32 = cuMemcpyDtoH_v2(host_addr as *u8, dev_ptrs[ri], byte_len)
        if drc != 0i32 {
          pcuda_write_stderr_str("phase gpu error: CUDA device-to-host readback failed\n")
          rc = -17i32
          break
        }
      }
      ri += 1usize
    }
  }

  let mut fi: usize = 0usize
  while fi < alloced {
    if fi < PCUDA_MAX_BINDINGS {
      let _ = cuMemFree_v2(dev_ptrs[fi])
    }
    fi += 1usize
  }
  let _ = cuModuleUnload(module[0usize])
  rc
}

fn pcuda_write_u64_at(base: *u8, idx: usize, val: u64) {
  let mut v: [u64; 1] = [val; 1]
  let dst: *u8 = ((base as usize) + idx * 8usize) as *u8
  let _ = memcpy(dst, ((&v[0usize] as *u64) as usize) as *u8, 8usize)
}

fn pcuda_ensure_context() -> i32 {
  if pcuda_gpu_disabled() {
    pcuda_write_stderr_str("phase gpu error: CUDA GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  let mut cur_ctx: [u64; 1] = [0u64; 1]
  let cur_rc: i32 = cuCtxGetCurrent(&mut cur_ctx[0usize] as *mut u64)
  if cur_rc != 0i32 || cur_ctx[0usize] == 0u64 {
    if cuInit(0u32) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA driver init failed (no GPU)\n")
      return -13i32
    }
    let mut dev: [i32; 1] = [0i32; 1]
    if cuDeviceGet(&mut dev[0usize] as *mut i32, 0i32) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: no CUDA GPU device available\n")
      return -13i32
    }
    let mut pctx: [u64; 1] = [0u64; 1]
    if cuDevicePrimaryCtxRetain(&mut pctx[0usize] as *mut u64, dev[0usize]) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA primary context retain failed\n")
      return -13i32
    }
    if cuCtxSetCurrent(pctx[0usize]) != 0i32 {
      pcuda_write_stderr_str("phase gpu error: CUDA context bind failed\n")
      return -13i32
    }
  }
  0i32
}

// Persistent shader handle layout: [u64 module, u64 func] (16 bytes)
pub fn phase_gpu_cuda_shader_load(
  ptx_src: *u8,
  src_len: usize,
  kernel_name: *u8,
  name_len: usize
) -> i64 {
  if pcuda_ensure_context() != 0i32 {
    return 0i64
  }
  if pcuda_is_null(ptx_src) || src_len == 0usize || src_len > PCUDA_MAX_SRC_BYTES {
    return 0i64
  }
  if pcuda_is_null(kernel_name) || name_len == 0usize || name_len > PCUDA_MAX_NAME_BYTES {
    return 0i64
  }
  let ptx_z: *u8 = calloc(src_len + 1usize, 1usize)
  if pcuda_is_null(ptx_z) {
    return 0i64
  }
  let _ = memcpy(ptx_z, ptx_src, src_len)

  let mut name_z: [u8; 257] = [0u8; 257]
  let _ = memcpy(&mut name_z[0usize] as *u8, kernel_name, name_len)
  name_z[name_len] = 0u8

  let mut module: [u64; 1] = [0u64; 1]
  if cuModuleLoadData(&mut module[0usize] as *mut u64, ptx_z) != 0i32 {
    free(ptx_z)
    pcuda_write_stderr_str("phase gpu error: CUDA PTX JIT compilation failed\n")
    return 0i64
  }
  free(ptx_z)

  let mut func: [u64; 1] = [0u64; 1]
  if cuModuleGetFunction(&mut func[0usize] as *mut u64, module[0usize], &name_z[0usize] as *u8) != 0i32 {
    let _ = cuModuleUnload(module[0usize])
    pcuda_write_stderr_str("phase gpu error: CUDA kernel entry point not found\n")
    return 0i64
  }

  let rec: *u8 = calloc(2usize, 8usize)
  if pcuda_is_null(rec) {
    let _ = cuModuleUnload(module[0usize])
    return 0i64
  }
  pcuda_write_u64_at(rec, 0usize, module[0usize])
  pcuda_write_u64_at(rec, 1usize, func[0usize])
  (rec as usize) as i64
}

pub fn phase_gpu_cuda_shader_free(shader: i64) {
  if shader <= 0i64 {
    return
  }
  let rec: *u8 = (shader as usize) as *u8
  let module: u64 = pcuda_read_u64_at(rec, 0usize)
  if module != 0u64 {
    let _ = cuModuleUnload(module)
  }
  free(rec)
}

// Persistent GPU f32 buffer handle layout: [u64 dev_ptr, u64 elem_count] (16 bytes)
pub fn phase_gpu_cuda_buf_alloc_f32(count: usize) -> i64 {
  if pcuda_ensure_context() != 0i32 {
    return 0i64
  }
  if count == 0usize || count > PCUDA_MAX_ELEMS {
    return 0i64
  }
  let byte_len: usize = count * 4usize
  let mut dptr: [u64; 1] = [0u64; 1]
  if cuMemAlloc_v2(&mut dptr[0usize] as *mut u64, byte_len) != 0i32 {
    pcuda_write_stderr_str("phase gpu error: CUDA persistent buffer allocation failed\n")
    return 0i64
  }
  let rec: *u8 = calloc(2usize, 8usize)
  if pcuda_is_null(rec) {
    let _ = cuMemFree_v2(dptr[0usize])
    return 0i64
  }
  pcuda_write_u64_at(rec, 0usize, dptr[0usize])
  pcuda_write_u64_at(rec, 1usize, count as u64)
  (rec as usize) as i64
}

pub fn phase_gpu_cuda_buf_free(buf: i64) {
  if buf <= 0i64 {
    return
  }
  let rec: *u8 = (buf as usize) as *u8
  let dptr: u64 = pcuda_read_u64_at(rec, 0usize)
  if dptr != 0u64 {
    let _ = cuMemFree_v2(dptr)
  }
  free(rec)
}

pub fn phase_gpu_cuda_buf_write_f32(buf: i64, src: *u8, count: usize) -> i32 {
  if pcuda_gpu_disabled() {
    pcuda_write_stderr_str("phase gpu error: CUDA GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  if buf <= 0i64 || pcuda_is_null(src) || count > PCUDA_MAX_ELEMS {
    return -11i32
  }
  let rec: *u8 = (buf as usize) as *u8
  let dptr: u64 = pcuda_read_u64_at(rec, 0usize)
  let cap: usize = pcuda_read_u64_at(rec, 1usize) as usize
  if dptr == 0u64 || count > cap {
    return -12i32
  }
  if count == 0usize {
    return 0i32
  }
  let rc: i32 = cuMemcpyHtoD_v2(dptr, src, count * 4usize)
  if rc != 0i32 {
    return -15i32
  }
  0i32
}

pub fn phase_gpu_cuda_buf_read_f32(buf: i64, out: *u8, count: usize) -> i32 {
  if pcuda_gpu_disabled() {
    pcuda_write_stderr_str("phase gpu error: CUDA GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  if buf <= 0i64 || pcuda_is_null(out) || count > PCUDA_MAX_ELEMS {
    return -11i32
  }
  let rec: *u8 = (buf as usize) as *u8
  let dptr: u64 = pcuda_read_u64_at(rec, 0usize)
  let cap: usize = pcuda_read_u64_at(rec, 1usize) as usize
  if dptr == 0u64 || count > cap {
    return -12i32
  }
  if count == 0usize {
    return 0i32
  }
  let rc: i32 = cuMemcpyDtoH_v2(out, dptr, count * 4usize)
  if rc != 0i32 {
    return -17i32
  }
  0i32
}

pub fn phase_gpu_cuda_dispatch_f32(
  shader: i64,
  buf_handles: *u8,
  num_bufs: usize,
  elem_count: usize
) -> i32 {
  if pcuda_gpu_disabled() {
    pcuda_write_stderr_str("phase gpu error: CUDA GPU disabled by PHASE_NO_GPU\n")
    return -10i32
  }
  if shader <= 0i64 || pcuda_is_null(buf_handles) || num_bufs == 0usize || num_bufs > PCUDA_MAX_BINDINGS {
    return -11i32
  }
  if elem_count > PCUDA_MAX_ELEMS {
    return -12i32
  }
  if elem_count == 0usize {
    return 0i32
  }
  let srec: *u8 = (shader as usize) as *u8
  let func: u64 = pcuda_read_u64_at(srec, 1usize)
  if func == 0u64 {
    return -11i32
  }
  let mut dev_ptrs: [u64; 16] = [0u64; 16]
  let mut i: usize = 0usize
  while i < num_bufs {
    let bh: i64 = pcuda_read_u64_at(buf_handles, i) as i64
    if bh <= 0i64 {
      return -14i32
    }
    let brec: *u8 = (bh as usize) as *u8
    let dptr: u64 = pcuda_read_u64_at(brec, 0usize)
    let cap: usize = pcuda_read_u64_at(brec, 1usize) as usize
    if dptr == 0u64 || elem_count > cap {
      return -14i32
    }
    dev_ptrs[i] = dptr
    i += 1usize
  }

  let mut len_u32: [u32; 1] = [elem_count as u32; 1]
  let mut kparams: [usize; 17] = [0usize; 17]
  let dp_base: usize = (&dev_ptrs[0usize] as *u64) as usize
  let mut pi: usize = 0usize
  while pi < num_bufs {
    kparams[pi] = dp_base + pi * 8usize
    pi += 1usize
  }
  kparams[num_bufs] = (&len_u32[0usize] as *u32) as usize

  let grid_x: u32 = ((elem_count + PCUDA_BLOCK_X - 1usize) / PCUDA_BLOCK_X) as u32
  let lrc: i32 = cuLaunchKernel(
    func,
    grid_x, 1u32, 1u32,
    PCUDA_BLOCK_X as u32, 1u32, 1u32,
    0u32,
    0u64,
    ((&kparams[0usize] as *usize) as usize) as *u8,
    0usize as *u8
  )
  if lrc != 0i32 {
    pcuda_write_stderr_str("phase gpu error: CUDA persistent kernel launch failed\n")
    return -16i32
  }
  if cuCtxSynchronize() != 0i32 {
    pcuda_write_stderr_str("phase gpu error: CUDA persistent kernel execution failed\n")
    return -16i32
  }
  0i32
}
