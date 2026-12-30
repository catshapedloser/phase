// std/soa.ph: Pure safe Phase Structure-of-Arrays (SoA) containers and BCE-proven batch kernels.
// Odin/Zig MultiArrayList pattern implemented strictly as a std/ library (zero core keyword,
// pure safe Phase, zero FFI, zero unproven phasec verify contracts).
//
// Containers:
//   - SoaVec3     : 3 contiguous f64 columns (x, y, z) for geometry, meshes, and vector fields
//   - SoaParticle : 8 contiguous columns (px, py, pz, vx, vy, vz, mass, active) for ECS/physics
//   - SoaTable4   : 4 contiguous i64 columns (c0..c3) for columnar analytics and ECS tables
//
// Every hot slice kernel carries explicit `requires` preconditions so Wuffs/SPARK BCE elides
// inner-loop bounds checks cleanly. Every container wrapper validates layout, capacity, index,
// and argument invariants fail-closed before invoking kernels.

pub const SOA_OK: i64 = 0
pub const SOA_ERR_OOB: i64 = -1
pub const SOA_ERR_EMPTY: i64 = -2
pub const SOA_ERR_CAP_OVERFLOW: i64 = -3
pub const SOA_ERR_LEN_MISMATCH: i64 = -4
pub const SOA_ERR_INVALID_ARG: i64 = -5
pub const SOA_ERR_CORRUPT_LAYOUT: i64 = -6

pub const SOA_DEFAULT_CAP: usize = 16
pub const SOA_MAX_CAP: usize = 67108864

fn soa_is_finite(x: f64) -> bool {
  ((bitcast_f64_u64(x) >> 52u64) & 2047u64) != 2047u64
}

fn soa_next_cap(cur_cap: usize, need: usize) -> usize {
  if need > SOA_MAX_CAP {
    return 0
  }
  if need <= cur_cap {
    return cur_cap
  }
  let mut ncap = if cur_cap < SOA_DEFAULT_CAP { SOA_DEFAULT_CAP } else { cur_cap }
  while ncap < need {
    if ncap >= SOA_MAX_CAP / 2 {
      ncap = SOA_MAX_CAP
      break
    }
    ncap = ncap * 2
  }
  ncap
}

fn soa_copy_f64(n: usize, dst: &mut [f64], src: &[f64])
  requires n <= dst.len
  requires n <= src.len
{
  for i in 0..n {
    dst[i] = src[i]
  }
}

fn soa_copy_i64(n: usize, dst: &mut [i64], src: &[i64])
  requires n <= dst.len
  requires n <= src.len
{
  for i in 0..n {
    dst[i] = src[i]
  }
}

fn soa_copy_u8(n: usize, dst: &mut [u8], src: &[u8])
  requires n <= dst.len
  requires n <= src.len
{
  for i in 0..n {
    dst[i] = src[i]
  }
}

// ============================================================================
// 1. SoaVec3: Contiguous 3-Column f64 Vector Container + Batch Kernels
// ============================================================================

pub struct Vec3 {
  pub x: f64,
  pub y: f64,
  pub z: f64,
}

pub fn vec3_new(x: f64, y: f64, z: f64) -> Vec3 {
  Vec3(x, y, z)
}

pub struct SoaVec3 {
  pub x: tensor<f64>[0],
  pub y: tensor<f64>[0],
  pub z: tensor<f64>[0],
  pub n: usize,
  pub cap: usize,
  pub err: i64,
}

pub fn soa_vec3_new(initial_cap: usize) -> SoaVec3 {
  if initial_cap > SOA_MAX_CAP {
    return SoaVec3(
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      0,
      0,
      SOA_ERR_CAP_OVERFLOW,
    )
  }
  let cap = if initial_cap < SOA_DEFAULT_CAP { SOA_DEFAULT_CAP } else { initial_cap }
  SoaVec3(
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    0,
    cap,
    SOA_OK,
  )
}

pub fn soa_vec3_len(s: &SoaVec3) -> usize {
  s.n
}

pub fn soa_vec3_cap(s: &SoaVec3) -> usize {
  s.cap
}

pub fn soa_vec3_is_empty(s: &SoaVec3) -> bool {
  s.n == 0
}

pub fn soa_vec3_err(s: &SoaVec3) -> i64 {
  s.err
}

pub fn soa_vec3_clear(s: &mut SoaVec3) {
  s.n = 0
  s.err = SOA_OK
}

pub fn soa_vec3_reserve(s: &mut SoaVec3, need: usize) -> bool {
  if need > SOA_MAX_CAP {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let ox = s.x.as_flat()
  let oy = s.y.as_flat()
  let oz = s.z.as_flat()
  if s.n > s.cap || s.cap > ox.len || s.cap > oy.len || s.cap > oz.len {
    s.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  if need <= s.cap {
    s.err = SOA_OK
    return true
  }
  let ncap = soa_next_cap(s.cap, need)
  if ncap == 0 || ncap < need {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let mut nx = tensor<f64>[ncap](0.0)
  let mut ny = tensor<f64>[ncap](0.0)
  let mut nz = tensor<f64>[ncap](0.0)
  let n = s.n
  if n <= nx.as_flat().len && n <= ny.as_flat().len && n <= nz.as_flat().len && n <= ox.len && n <= oy.len && n <= oz.len {
    soa_copy_f64(n, nx.as_flat_mut(), ox)
    soa_copy_f64(n, ny.as_flat_mut(), oy)
    soa_copy_f64(n, nz.as_flat_mut(), oz)
  } else {
    s.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  s.x = nx
  s.y = ny
  s.z = nz
  s.cap = ncap
  s.err = SOA_OK
  true
}

pub fn soa_vec3_push(s: &mut SoaVec3, v: Vec3) -> bool {
  if s.n >= SOA_MAX_CAP {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let idx = s.n
  if idx >= s.cap {
    if !soa_vec3_reserve(s, idx + 1) {
      return false
    }
  }
  let mut xf = s.x.as_flat_mut()
  let mut yf = s.y.as_flat_mut()
  let mut zf = s.z.as_flat_mut()
  if idx < xf.len && idx < yf.len && idx < zf.len {
    xf[idx] = v.x
    yf[idx] = v.y
    zf[idx] = v.z
    s.n = idx + 1
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_push_xyz(s: &mut SoaVec3, x: f64, y: f64, z: f64) -> bool {
  soa_vec3_push(s, Vec3(x, y, z))
}

pub fn soa_vec3_get(s: &SoaVec3, i: usize, out: &mut Vec3) -> bool {
  if i >= s.n {
    return false
  }
  let xf = s.x.as_flat()
  let yf = s.y.as_flat()
  let zf = s.z.as_flat()
  if i < xf.len && i < yf.len && i < zf.len {
    *out = Vec3(xf[i], yf[i], zf[i])
    return true
  }
  false
}

pub fn soa_vec3_set(s: &mut SoaVec3, i: usize, v: Vec3) -> bool {
  if i >= s.n {
    s.err = SOA_ERR_OOB
    return false
  }
  let mut xf = s.x.as_flat_mut()
  let mut yf = s.y.as_flat_mut()
  let mut zf = s.z.as_flat_mut()
  if i < xf.len && i < yf.len && i < zf.len {
    xf[i] = v.x
    yf[i] = v.y
    zf[i] = v.z
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_pop(s: &mut SoaVec3, out: &mut Vec3) -> bool {
  if s.n == 0 {
    s.err = SOA_ERR_EMPTY
    return false
  }
  let last = s.n - 1
  let xf = s.x.as_flat()
  let yf = s.y.as_flat()
  let zf = s.z.as_flat()
  if last < xf.len && last < yf.len && last < zf.len {
    *out = Vec3(xf[last], yf[last], zf[last])
    s.n = last
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_swap_remove(s: &mut SoaVec3, i: usize, out: &mut Vec3) -> bool {
  if s.n == 0 || i >= s.n {
    s.err = SOA_ERR_OOB
    return false
  }
  let last = s.n - 1
  let mut xf = s.x.as_flat_mut()
  let mut yf = s.y.as_flat_mut()
  let mut zf = s.z.as_flat_mut()
  if i < xf.len && i < yf.len && i < zf.len && last < xf.len && last < yf.len && last < zf.len {
    *out = Vec3(xf[i], yf[i], zf[i])
    if i != last {
      xf[i] = xf[last]
      yf[i] = yf[last]
      zf[i] = zf[last]
    }
    s.n = last
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_dot_sum_slices(
  n: usize,
  ax: &[f64],
  ay: &[f64],
  az: &[f64],
  bx: &[f64],
  by: &[f64],
  bz: &[f64],
) -> f64
  requires n <= ax.len
  requires n <= ay.len
  requires n <= az.len
  requires n <= bx.len
  requires n <= by.len
  requires n <= bz.len
{
  let mut acc: f64 = 0.0
  for i in 0..n {
    acc = acc + ax[i] * bx[i] + ay[i] * by[i] + az[i] * bz[i]
  }
  acc
}

pub fn soa_vec3_dot_sum(a: &SoaVec3, b: &SoaVec3, out: &mut f64) -> bool {
  if a.n != b.n {
    return false
  }
  let n = a.n
  let ax = a.x.as_flat()
  let ay = a.y.as_flat()
  let az = a.z.as_flat()
  let bx = b.x.as_flat()
  let by = b.y.as_flat()
  let bz = b.z.as_flat()
  if n <= ax.len && n <= ay.len && n <= az.len && n <= bx.len && n <= by.len && n <= bz.len {
    *out = soa_vec3_dot_sum_slices(n, ax, ay, az, bx, by, bz)
    return true
  }
  false
}

pub fn soa_vec3_axpy_slices(
  n: usize,
  dx: &mut [f64],
  dy: &mut [f64],
  dz: &mut [f64],
  sx: &[f64],
  sy: &[f64],
  sz: &[f64],
  alpha: f64,
)
  requires n <= dx.len
  requires n <= dy.len
  requires n <= dz.len
  requires n <= sx.len
  requires n <= sy.len
  requires n <= sz.len
{
  for i in 0..n {
    dx[i] = dx[i] + alpha * sx[i]
    dy[i] = dy[i] + alpha * sy[i]
    dz[i] = dz[i] + alpha * sz[i]
  }
}

pub fn soa_vec3_axpy(dst: &mut SoaVec3, src: &SoaVec3, alpha: f64) -> bool {
  if !soa_is_finite(alpha) {
    dst.err = SOA_ERR_INVALID_ARG
    return false
  }
  if dst.n != src.n {
    dst.err = SOA_ERR_LEN_MISMATCH
    return false
  }
  let n = dst.n
  let mut dx = dst.x.as_flat_mut()
  let mut dy = dst.y.as_flat_mut()
  let mut dz = dst.z.as_flat_mut()
  let sx = src.x.as_flat()
  let sy = src.y.as_flat()
  let sz = src.z.as_flat()
  if n <= dx.len && n <= dy.len && n <= dz.len && n <= sx.len && n <= sy.len && n <= sz.len {
    soa_vec3_axpy_slices(n, dx, dy, dz, sx, sy, sz, alpha)
    dst.err = SOA_OK
    return true
  }
  dst.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_scale_slices(
  n: usize,
  x: &mut [f64],
  y: &mut [f64],
  z: &mut [f64],
  factor: f64,
)
  requires n <= x.len
  requires n <= y.len
  requires n <= z.len
{
  for i in 0..n {
    x[i] = x[i] * factor
    y[i] = y[i] * factor
    z[i] = z[i] * factor
  }
}

pub fn soa_vec3_scale(s: &mut SoaVec3, factor: f64) -> bool {
  if !soa_is_finite(factor) {
    s.err = SOA_ERR_INVALID_ARG
    return false
  }
  let n = s.n
  let mut xf = s.x.as_flat_mut()
  let mut yf = s.y.as_flat_mut()
  let mut zf = s.z.as_flat_mut()
  if n <= xf.len && n <= yf.len && n <= zf.len {
    soa_vec3_scale_slices(n, xf, yf, zf, factor)
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_vec3_norm_sq_sum_slices(n: usize, x: &[f64], y: &[f64], z: &[f64]) -> f64
  requires n <= x.len
  requires n <= y.len
  requires n <= z.len
{
  let mut acc: f64 = 0.0
  for i in 0..n {
    let xi = x[i]
    let yi = y[i]
    let zi = z[i]
    acc = acc + xi * xi + yi * yi + zi * zi
  }
  acc
}

pub fn soa_vec3_norm_sq_sum(s: &SoaVec3, out: &mut f64) -> bool {
  let n = s.n
  let xf = s.x.as_flat()
  let yf = s.y.as_flat()
  let zf = s.z.as_flat()
  if n <= xf.len && n <= yf.len && n <= zf.len {
    *out = soa_vec3_norm_sq_sum_slices(n, xf, yf, zf)
    return true
  }
  false
}

pub fn soa_vec3_filter_radius_mask_slices(
  n: usize,
  x: &[f64],
  y: &[f64],
  z: &[f64],
  max_r2: f64,
  mask: &mut [u8],
) -> usize
  requires n <= x.len
  requires n <= y.len
  requires n <= z.len
  requires n <= mask.len
{
  let mut kept: usize = 0
  for i in 0..n {
    let xi = x[i]
    let yi = y[i]
    let zi = z[i]
    let r2 = xi * xi + yi * yi + zi * zi
    if r2 <= max_r2 {
      mask[i] = 1
      kept += 1
    } else {
      mask[i] = 0
    }
  }
  kept
}

pub fn soa_vec3_filter_radius_mask(
  s: &SoaVec3,
  max_r2: f64,
  mask: &mut [u8],
  out_count: &mut usize,
) -> bool {
  if !soa_is_finite(max_r2) || max_r2 < 0.0 {
    return false
  }
  let n = s.n
  let xf = s.x.as_flat()
  let yf = s.y.as_flat()
  let zf = s.z.as_flat()
  if n <= xf.len && n <= yf.len && n <= zf.len && n <= mask.len {
    *out_count = soa_vec3_filter_radius_mask_slices(n, xf, yf, zf, max_r2, mask)
    return true
  }
  false
}

pub fn soa_vec3_compact_slices(
  n: usize,
  x: &mut [f64],
  y: &mut [f64],
  z: &mut [f64],
  mask: &[u8],
) -> usize
  requires n <= x.len
  requires n <= y.len
  requires n <= z.len
  requires n <= mask.len
{
  let mut w: usize = 0
  for i in 0..n {
    if mask[i] != 0 {
      if w < i && w < n {
        x[w] = x[i]
        y[w] = y[i]
        z[w] = z[i]
      }
      w += 1
    }
  }
  w
}

pub fn soa_vec3_compact_by_mask(s: &mut SoaVec3, mask: &[u8]) -> bool {
  let n = s.n
  if mask.len < n {
    s.err = SOA_ERR_LEN_MISMATCH
    return false
  }
  let mut xf = s.x.as_flat_mut()
  let mut yf = s.y.as_flat_mut()
  let mut zf = s.z.as_flat_mut()
  if n <= xf.len && n <= yf.len && n <= zf.len && n <= mask.len {
    s.n = soa_vec3_compact_slices(n, xf, yf, zf, mask)
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

// ============================================================================
// 2. SoaParticle: Contiguous 8-Column Physics/ECS Particle Container + Kernels
// ============================================================================

pub struct Particle {
  pub px: f64,
  pub py: f64,
  pub pz: f64,
  pub vx: f64,
  pub vy: f64,
  pub vz: f64,
  pub mass: f64,
  pub active: u8,
}

pub fn particle_new(
  px: f64,
  py: f64,
  pz: f64,
  vx: f64,
  vy: f64,
  vz: f64,
  mass: f64,
  active: u8,
) -> Particle {
  Particle(px, py, pz, vx, vy, vz, mass, active)
}

pub struct SoaParticle {
  pub px: tensor<f64>[0],
  pub py: tensor<f64>[0],
  pub pz: tensor<f64>[0],
  pub vx: tensor<f64>[0],
  pub vy: tensor<f64>[0],
  pub vz: tensor<f64>[0],
  pub mass: tensor<f64>[0],
  pub active: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
  pub err: i64,
}

pub fn soa_particle_new(initial_cap: usize) -> SoaParticle {
  if initial_cap > SOA_MAX_CAP {
    return SoaParticle(
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<f64>[0](0.0),
      tensor<u8>[0](0),
      0,
      0,
      SOA_ERR_CAP_OVERFLOW,
    )
  }
  let cap = if initial_cap < SOA_DEFAULT_CAP { SOA_DEFAULT_CAP } else { initial_cap }
  SoaParticle(
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<u8>[cap](0),
    0,
    cap,
    SOA_OK,
  )
}

pub fn soa_particle_len(s: &SoaParticle) -> usize {
  s.n
}

pub fn soa_particle_cap(s: &SoaParticle) -> usize {
  s.cap
}

pub fn soa_particle_is_empty(s: &SoaParticle) -> bool {
  s.n == 0
}

pub fn soa_particle_err(s: &SoaParticle) -> i64 {
  s.err
}

pub fn soa_particle_clear(s: &mut SoaParticle) {
  s.n = 0
  s.err = SOA_OK
}

pub fn soa_particle_reserve(s: &mut SoaParticle, need: usize) -> bool {
  if need > SOA_MAX_CAP {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let opx = s.px.as_flat()
  let opy = s.py.as_flat()
  let opz = s.pz.as_flat()
  let ovx = s.vx.as_flat()
  let ovy = s.vy.as_flat()
  let ovz = s.vz.as_flat()
  let om = s.mass.as_flat()
  let oa = s.active.as_flat()
  if s.n > s.cap || s.cap > opx.len || s.cap > opy.len || s.cap > opz.len || s.cap > ovx.len || s.cap > ovy.len || s.cap > ovz.len || s.cap > om.len || s.cap > oa.len {
    s.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  if need <= s.cap {
    s.err = SOA_OK
    return true
  }
  let ncap = soa_next_cap(s.cap, need)
  if ncap == 0 || ncap < need {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let mut npx = tensor<f64>[ncap](0.0)
  let mut npy = tensor<f64>[ncap](0.0)
  let mut npz = tensor<f64>[ncap](0.0)
  let mut nvx = tensor<f64>[ncap](0.0)
  let mut nvy = tensor<f64>[ncap](0.0)
  let mut nvz = tensor<f64>[ncap](0.0)
  let mut nm = tensor<f64>[ncap](0.0)
  let mut na = tensor<u8>[ncap](0)
  let n = s.n
  if n <= npx.as_flat().len && n <= npy.as_flat().len && n <= npz.as_flat().len && n <= nvx.as_flat().len && n <= nvy.as_flat().len && n <= nvz.as_flat().len && n <= nm.as_flat().len && n <= na.as_flat().len && n <= opx.len && n <= opy.len && n <= opz.len && n <= ovx.len && n <= ovy.len && n <= ovz.len && n <= om.len && n <= oa.len {
    soa_copy_f64(n, npx.as_flat_mut(), opx)
    soa_copy_f64(n, npy.as_flat_mut(), opy)
    soa_copy_f64(n, npz.as_flat_mut(), opz)
    soa_copy_f64(n, nvx.as_flat_mut(), ovx)
    soa_copy_f64(n, nvy.as_flat_mut(), ovy)
    soa_copy_f64(n, nvz.as_flat_mut(), ovz)
    soa_copy_f64(n, nm.as_flat_mut(), om)
    soa_copy_u8(n, na.as_flat_mut(), oa)
  } else {
    s.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  s.px = npx
  s.py = npy
  s.pz = npz
  s.vx = nvx
  s.vy = nvy
  s.vz = nvz
  s.mass = nm
  s.active = na
  s.cap = ncap
  s.err = SOA_OK
  true
}

fn particle_is_valid(p: Particle) -> bool {
  soa_is_finite(p.mass) && p.mass >= 0.0 && (p.active == 0 || p.active == 1)
}

pub fn soa_particle_push(s: &mut SoaParticle, p: Particle) -> bool {
  if !particle_is_valid(p) {
    s.err = SOA_ERR_INVALID_ARG
    return false
  }
  if s.n >= SOA_MAX_CAP {
    s.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let idx = s.n
  if idx >= s.cap {
    if !soa_particle_reserve(s, idx + 1) {
      return false
    }
  }
  let mut pxf = s.px.as_flat_mut()
  let mut pyf = s.py.as_flat_mut()
  let mut pzf = s.pz.as_flat_mut()
  let mut vxf = s.vx.as_flat_mut()
  let mut vyf = s.vy.as_flat_mut()
  let mut vzf = s.vz.as_flat_mut()
  let mut mf = s.mass.as_flat_mut()
  let mut af = s.active.as_flat_mut()
  if idx < pxf.len && idx < pyf.len && idx < pzf.len && idx < vxf.len && idx < vyf.len && idx < vzf.len && idx < mf.len && idx < af.len {
    pxf[idx] = p.px
    pyf[idx] = p.py
    pzf[idx] = p.pz
    vxf[idx] = p.vx
    vyf[idx] = p.vy
    vzf[idx] = p.vz
    mf[idx] = p.mass
    af[idx] = p.active
    s.n = idx + 1
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_particle_get(s: &SoaParticle, i: usize, out: &mut Particle) -> bool {
  if i >= s.n {
    return false
  }
  let pxf = s.px.as_flat()
  let pyf = s.py.as_flat()
  let pzf = s.pz.as_flat()
  let vxf = s.vx.as_flat()
  let vyf = s.vy.as_flat()
  let vzf = s.vz.as_flat()
  let mf = s.mass.as_flat()
  let af = s.active.as_flat()
  if i < pxf.len && i < pyf.len && i < pzf.len && i < vxf.len && i < vyf.len && i < vzf.len && i < mf.len && i < af.len {
    *out = Particle(pxf[i], pyf[i], pzf[i], vxf[i], vyf[i], vzf[i], mf[i], af[i])
    return true
  }
  false
}

pub fn soa_particle_set(s: &mut SoaParticle, i: usize, p: Particle) -> bool {
  if !particle_is_valid(p) {
    s.err = SOA_ERR_INVALID_ARG
    return false
  }
  if i >= s.n {
    s.err = SOA_ERR_OOB
    return false
  }
  let mut pxf = s.px.as_flat_mut()
  let mut pyf = s.py.as_flat_mut()
  let mut pzf = s.pz.as_flat_mut()
  let mut vxf = s.vx.as_flat_mut()
  let mut vyf = s.vy.as_flat_mut()
  let mut vzf = s.vz.as_flat_mut()
  let mut mf = s.mass.as_flat_mut()
  let mut af = s.active.as_flat_mut()
  if i < pxf.len && i < pyf.len && i < pzf.len && i < vxf.len && i < vyf.len && i < vzf.len && i < mf.len && i < af.len {
    pxf[i] = p.px
    pyf[i] = p.py
    pzf[i] = p.pz
    vxf[i] = p.vx
    vyf[i] = p.vy
    vzf[i] = p.vz
    mf[i] = p.mass
    af[i] = p.active
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_particle_pop(s: &mut SoaParticle, out: &mut Particle) -> bool {
  if s.n == 0 {
    s.err = SOA_ERR_EMPTY
    return false
  }
  let last = s.n - 1
  let pxf = s.px.as_flat()
  let pyf = s.py.as_flat()
  let pzf = s.pz.as_flat()
  let vxf = s.vx.as_flat()
  let vyf = s.vy.as_flat()
  let vzf = s.vz.as_flat()
  let mf = s.mass.as_flat()
  let af = s.active.as_flat()
  if last < pxf.len && last < pyf.len && last < pzf.len && last < vxf.len && last < vyf.len && last < vzf.len && last < mf.len && last < af.len {
    *out = Particle(pxf[last], pyf[last], pzf[last], vxf[last], vyf[last], vzf[last], mf[last], af[last])
    s.n = last
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_particle_swap_remove(s: &mut SoaParticle, i: usize, out: &mut Particle) -> bool {
  if s.n == 0 || i >= s.n {
    s.err = SOA_ERR_OOB
    return false
  }
  let last = s.n - 1
  let mut pxf = s.px.as_flat_mut()
  let mut pyf = s.py.as_flat_mut()
  let mut pzf = s.pz.as_flat_mut()
  let mut vxf = s.vx.as_flat_mut()
  let mut vyf = s.vy.as_flat_mut()
  let mut vzf = s.vz.as_flat_mut()
  let mut mf = s.mass.as_flat_mut()
  let mut af = s.active.as_flat_mut()
  if i < pxf.len && i < pyf.len && i < pzf.len && i < vxf.len && i < vyf.len && i < vzf.len && i < mf.len && i < af.len && last < pxf.len && last < pyf.len && last < pzf.len && last < vxf.len && last < vyf.len && last < vzf.len && last < mf.len && last < af.len {
    *out = Particle(pxf[i], pyf[i], pzf[i], vxf[i], vyf[i], vzf[i], mf[i], af[i])
    if i != last {
      pxf[i] = pxf[last]
      pyf[i] = pyf[last]
      pzf[i] = pzf[last]
      vxf[i] = vxf[last]
      vyf[i] = vyf[last]
      vzf[i] = vzf[last]
      mf[i] = mf[last]
      af[i] = af[last]
    }
    s.n = last
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_particle_integrate_slices(
  n: usize,
  px: &mut [f64],
  py: &mut [f64],
  pz: &mut [f64],
  vx: &mut [f64],
  vy: &mut [f64],
  vz: &mut [f64],
  active: &[u8],
  gx: f64,
  gy: f64,
  gz: f64,
  drag: f64,
  dt: f64,
)
  requires n <= px.len
  requires n <= py.len
  requires n <= pz.len
  requires n <= vx.len
  requires n <= vy.len
  requires n <= vz.len
  requires n <= active.len
{
  let gxdt = gx * dt
  let gydt = gy * dt
  let gzdt = gz * dt
  for i in 0..n {
    if active[i] != 0 {
      let nvx = (vx[i] + gxdt) * drag
      let nvy = (vy[i] + gydt) * drag
      let nvz = (vz[i] + gzdt) * drag
      vx[i] = nvx
      vy[i] = nvy
      vz[i] = nvz
      px[i] = px[i] + nvx * dt
      py[i] = py[i] + nvy * dt
      pz[i] = pz[i] + nvz * dt
    }
  }
}

pub fn soa_particle_integrate(
  s: &mut SoaParticle,
  gx: f64,
  gy: f64,
  gz: f64,
  drag: f64,
  dt: f64,
) -> bool {
  if !soa_is_finite(gx) || !soa_is_finite(gy) || !soa_is_finite(gz) || !soa_is_finite(drag) || !soa_is_finite(dt) || drag < 0.0 || dt < 0.0 {
    s.err = SOA_ERR_INVALID_ARG
    return false
  }
  let n = s.n
  let mut pxf = s.px.as_flat_mut()
  let mut pyf = s.py.as_flat_mut()
  let mut pzf = s.pz.as_flat_mut()
  let mut vxf = s.vx.as_flat_mut()
  let mut vyf = s.vy.as_flat_mut()
  let mut vzf = s.vz.as_flat_mut()
  let af = s.active.as_flat()
  if n <= pxf.len && n <= pyf.len && n <= pzf.len && n <= vxf.len && n <= vyf.len && n <= vzf.len && n <= af.len {
    soa_particle_integrate_slices(n, pxf, pyf, pzf, vxf, vyf, vzf, af, gx, gy, gz, drag, dt)
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_particle_reduce_energy_slices(
  n: usize,
  vx: &[f64],
  vy: &[f64],
  vz: &[f64],
  mass: &[f64],
  active: &[u8],
) -> f64
  requires n <= vx.len
  requires n <= vy.len
  requires n <= vz.len
  requires n <= mass.len
  requires n <= active.len
{
  let mut energy: f64 = 0.0
  for i in 0..n {
    if active[i] != 0 {
      let xi = vx[i]
      let yi = vy[i]
      let zi = vz[i]
      energy = energy + 0.5 * mass[i] * (xi * xi + yi * yi + zi * zi)
    }
  }
  energy
}

pub fn soa_particle_reduce_energy(s: &SoaParticle, out_energy: &mut f64) -> bool {
  let n = s.n
  let vxf = s.vx.as_flat()
  let vyf = s.vy.as_flat()
  let vzf = s.vz.as_flat()
  let mf = s.mass.as_flat()
  let af = s.active.as_flat()
  if n <= vxf.len && n <= vyf.len && n <= vzf.len && n <= mf.len && n <= af.len {
    *out_energy = soa_particle_reduce_energy_slices(n, vxf, vyf, vzf, mf, af)
    return true
  }
  false
}

pub fn soa_particle_momentum_slices(
  n: usize,
  vx: &[f64],
  vy: &[f64],
  vz: &[f64],
  mass: &[f64],
  active: &[u8],
) -> Vec3
  requires n <= vx.len
  requires n <= vy.len
  requires n <= vz.len
  requires n <= mass.len
  requires n <= active.len
{
  let mut mx: f64 = 0.0
  let mut my: f64 = 0.0
  let mut mz: f64 = 0.0
  for i in 0..n {
    if active[i] != 0 {
      let m = mass[i]
      mx = mx + m * vx[i]
      my = my + m * vy[i]
      mz = mz + m * vz[i]
    }
  }
  Vec3(mx, my, mz)
}

pub fn soa_particle_momentum(s: &SoaParticle, out: &mut Vec3) -> bool {
  let n = s.n
  let vxf = s.vx.as_flat()
  let vyf = s.vy.as_flat()
  let vzf = s.vz.as_flat()
  let mf = s.mass.as_flat()
  let af = s.active.as_flat()
  if n <= vxf.len && n <= vyf.len && n <= vzf.len && n <= mf.len && n <= af.len {
    *out = soa_particle_momentum_slices(n, vxf, vyf, vzf, mf, af)
    return true
  }
  false
}

pub fn soa_particle_count_active_slices(n: usize, active: &[u8]) -> usize
  requires n <= active.len
{
  let mut count: usize = 0
  for i in 0..n {
    if active[i] != 0 {
      count += 1
    }
  }
  count
}

pub fn soa_particle_count_active(s: &SoaParticle, out_count: &mut usize) -> bool {
  let n = s.n
  let af = s.active.as_flat()
  if n <= af.len {
    *out_count = soa_particle_count_active_slices(n, af)
    return true
  }
  false
}

pub fn soa_particle_filter_mask_slices(
  n: usize,
  px: &[f64],
  py: &[f64],
  pz: &[f64],
  active: &[u8],
  min_y: f64,
  max_r2: f64,
  mask: &mut [u8],
) -> usize
  requires n <= px.len
  requires n <= py.len
  requires n <= pz.len
  requires n <= active.len
  requires n <= mask.len
{
  let mut kept: usize = 0
  for i in 0..n {
    let xi = px[i]
    let yi = py[i]
    let zi = pz[i]
    let r2 = xi * xi + yi * yi + zi * zi
    if active[i] != 0 && yi >= min_y && r2 <= max_r2 {
      mask[i] = 1
      kept += 1
    } else {
      mask[i] = 0
    }
  }
  kept
}

pub fn soa_particle_filter_mask(
  s: &SoaParticle,
  min_y: f64,
  max_r2: f64,
  mask: &mut [u8],
  out_count: &mut usize,
) -> bool {
  if !soa_is_finite(min_y) || !soa_is_finite(max_r2) || max_r2 < 0.0 {
    return false
  }
  let n = s.n
  let pxf = s.px.as_flat()
  let pyf = s.py.as_flat()
  let pzf = s.pz.as_flat()
  let af = s.active.as_flat()
  if n <= pxf.len && n <= pyf.len && n <= pzf.len && n <= af.len && n <= mask.len {
    *out_count = soa_particle_filter_mask_slices(n, pxf, pyf, pzf, af, min_y, max_r2, mask)
    return true
  }
  false
}

pub fn soa_particle_compact_slices(
  n: usize,
  px: &mut [f64],
  py: &mut [f64],
  pz: &mut [f64],
  vx: &mut [f64],
  vy: &mut [f64],
  vz: &mut [f64],
  mass: &mut [f64],
  active: &mut [u8],
  mask: &[u8],
) -> usize
  requires n <= px.len
  requires n <= py.len
  requires n <= pz.len
  requires n <= vx.len
  requires n <= vy.len
  requires n <= vz.len
  requires n <= mass.len
  requires n <= active.len
  requires n <= mask.len
{
  let mut w: usize = 0
  for i in 0..n {
    if mask[i] != 0 {
      if w < i && w < n {
        px[w] = px[i]
        py[w] = py[i]
        pz[w] = pz[i]
        vx[w] = vx[i]
        vy[w] = vy[i]
        vz[w] = vz[i]
        mass[w] = mass[i]
        active[w] = active[i]
      }
      w += 1
    }
  }
  w
}

pub fn soa_particle_compact_by_mask(s: &mut SoaParticle, mask: &[u8]) -> bool {
  let n = s.n
  if mask.len < n {
    s.err = SOA_ERR_LEN_MISMATCH
    return false
  }
  let mut pxf = s.px.as_flat_mut()
  let mut pyf = s.py.as_flat_mut()
  let mut pzf = s.pz.as_flat_mut()
  let mut vxf = s.vx.as_flat_mut()
  let mut vyf = s.vy.as_flat_mut()
  let mut vzf = s.vz.as_flat_mut()
  let mut mf = s.mass.as_flat_mut()
  let mut af = s.active.as_flat_mut()
  if n <= pxf.len && n <= pyf.len && n <= pzf.len && n <= vxf.len && n <= vyf.len && n <= vzf.len && n <= mf.len && n <= af.len && n <= mask.len {
    s.n = soa_particle_compact_slices(n, pxf, pyf, pzf, vxf, vyf, vzf, mf, af, mask)
    s.err = SOA_OK
    return true
  }
  s.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

// ============================================================================
// 3. SoaTable4: Contiguous 4-Column i64 Columnar Table + Query Kernels
// ============================================================================

pub struct Row4 {
  pub c0: i64,
  pub c1: i64,
  pub c2: i64,
  pub c3: i64,
}

pub fn row4_new(c0: i64, c1: i64, c2: i64, c3: i64) -> Row4 {
  Row4(c0, c1, c2, c3)
}

pub struct SoaTable4 {
  pub c0: tensor<i64>[0],
  pub c1: tensor<i64>[0],
  pub c2: tensor<i64>[0],
  pub c3: tensor<i64>[0],
  pub n: usize,
  pub cap: usize,
  pub err: i64,
}

pub fn soa_table4_new(initial_cap: usize) -> SoaTable4 {
  if initial_cap > SOA_MAX_CAP {
    return SoaTable4(
      tensor<i64>[0](0),
      tensor<i64>[0](0),
      tensor<i64>[0](0),
      tensor<i64>[0](0),
      0,
      0,
      SOA_ERR_CAP_OVERFLOW,
    )
  }
  let cap = if initial_cap < SOA_DEFAULT_CAP { SOA_DEFAULT_CAP } else { initial_cap }
  SoaTable4(
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    0,
    cap,
    SOA_OK,
  )
}

pub fn soa_table4_len(t: &SoaTable4) -> usize {
  t.n
}

pub fn soa_table4_cap(t: &SoaTable4) -> usize {
  t.cap
}

pub fn soa_table4_is_empty(t: &SoaTable4) -> bool {
  t.n == 0
}

pub fn soa_table4_err(t: &SoaTable4) -> i64 {
  t.err
}

pub fn soa_table4_clear(t: &mut SoaTable4) {
  t.n = 0
  t.err = SOA_OK
}

pub fn soa_table4_reserve(t: &mut SoaTable4, need: usize) -> bool {
  if need > SOA_MAX_CAP {
    t.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let o0 = t.c0.as_flat()
  let o1 = t.c1.as_flat()
  let o2 = t.c2.as_flat()
  let o3 = t.c3.as_flat()
  if t.n > t.cap || t.cap > o0.len || t.cap > o1.len || t.cap > o2.len || t.cap > o3.len {
    t.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  if need <= t.cap {
    t.err = SOA_OK
    return true
  }
  let ncap = soa_next_cap(t.cap, need)
  if ncap == 0 || ncap < need {
    t.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let mut n0 = tensor<i64>[ncap](0)
  let mut n1 = tensor<i64>[ncap](0)
  let mut n2 = tensor<i64>[ncap](0)
  let mut n3 = tensor<i64>[ncap](0)
  let n = t.n
  if n <= n0.as_flat().len && n <= n1.as_flat().len && n <= n2.as_flat().len && n <= n3.as_flat().len && n <= o0.len && n <= o1.len && n <= o2.len && n <= o3.len {
    soa_copy_i64(n, n0.as_flat_mut(), o0)
    soa_copy_i64(n, n1.as_flat_mut(), o1)
    soa_copy_i64(n, n2.as_flat_mut(), o2)
    soa_copy_i64(n, n3.as_flat_mut(), o3)
  } else {
    t.err = SOA_ERR_CORRUPT_LAYOUT
    return false
  }
  t.c0 = n0
  t.c1 = n1
  t.c2 = n2
  t.c3 = n3
  t.cap = ncap
  t.err = SOA_OK
  true
}

pub fn soa_table4_push(t: &mut SoaTable4, row: Row4) -> bool {
  if t.n >= SOA_MAX_CAP {
    t.err = SOA_ERR_CAP_OVERFLOW
    return false
  }
  let idx = t.n
  if idx >= t.cap {
    if !soa_table4_reserve(t, idx + 1) {
      return false
    }
  }
  let mut f0 = t.c0.as_flat_mut()
  let mut f1 = t.c1.as_flat_mut()
  let mut f2 = t.c2.as_flat_mut()
  let mut f3 = t.c3.as_flat_mut()
  if idx < f0.len && idx < f1.len && idx < f2.len && idx < f3.len {
    f0[idx] = row.c0
    f1[idx] = row.c1
    f2[idx] = row.c2
    f3[idx] = row.c3
    t.n = idx + 1
    t.err = SOA_OK
    return true
  }
  t.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_table4_push_row(t: &mut SoaTable4, c0: i64, c1: i64, c2: i64, c3: i64) -> bool {
  soa_table4_push(t, Row4(c0, c1, c2, c3))
}

pub fn soa_table4_get(t: &SoaTable4, i: usize, out: &mut Row4) -> bool {
  if i >= t.n {
    return false
  }
  let f0 = t.c0.as_flat()
  let f1 = t.c1.as_flat()
  let f2 = t.c2.as_flat()
  let f3 = t.c3.as_flat()
  if i < f0.len && i < f1.len && i < f2.len && i < f3.len {
    *out = Row4(f0[i], f1[i], f2[i], f3[i])
    return true
  }
  false
}

pub fn soa_table4_set(t: &mut SoaTable4, i: usize, row: Row4) -> bool {
  if i >= t.n {
    t.err = SOA_ERR_OOB
    return false
  }
  let mut f0 = t.c0.as_flat_mut()
  let mut f1 = t.c1.as_flat_mut()
  let mut f2 = t.c2.as_flat_mut()
  let mut f3 = t.c3.as_flat_mut()
  if i < f0.len && i < f1.len && i < f2.len && i < f3.len {
    f0[i] = row.c0
    f1[i] = row.c1
    f2[i] = row.c2
    f3[i] = row.c3
    t.err = SOA_OK
    return true
  }
  t.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_table4_pop(t: &mut SoaTable4, out: &mut Row4) -> bool {
  if t.n == 0 {
    t.err = SOA_ERR_EMPTY
    return false
  }
  let last = t.n - 1
  let f0 = t.c0.as_flat()
  let f1 = t.c1.as_flat()
  let f2 = t.c2.as_flat()
  let f3 = t.c3.as_flat()
  if last < f0.len && last < f1.len && last < f2.len && last < f3.len {
    *out = Row4(f0[last], f1[last], f2[last], f3[last])
    t.n = last
    t.err = SOA_OK
    return true
  }
  t.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_table4_swap_remove(t: &mut SoaTable4, i: usize, out: &mut Row4) -> bool {
  if t.n == 0 || i >= t.n {
    t.err = SOA_ERR_OOB
    return false
  }
  let last = t.n - 1
  let mut f0 = t.c0.as_flat_mut()
  let mut f1 = t.c1.as_flat_mut()
  let mut f2 = t.c2.as_flat_mut()
  let mut f3 = t.c3.as_flat_mut()
  if i < f0.len && i < f1.len && i < f2.len && i < f3.len && last < f0.len && last < f1.len && last < f2.len && last < f3.len {
    *out = Row4(f0[i], f1[i], f2[i], f3[i])
    if i != last {
      f0[i] = f0[last]
      f1[i] = f1[last]
      f2[i] = f2[last]
      f3[i] = f3[last]
    }
    t.n = last
    t.err = SOA_OK
    return true
  }
  t.err = SOA_ERR_CORRUPT_LAYOUT
  false
}

pub fn soa_col_sum_i64(n: usize, col: &[i64]) -> i64
  requires n <= col.len
{
  let mut acc: i64 = 0
  for i in 0..n {
    acc = acc + col[i]
  }
  acc
}

pub fn soa_col_dot_i64(n: usize, a: &[i64], b: &[i64]) -> i64
  requires n <= a.len
  requires n <= b.len
{
  let mut acc: i64 = 0
  for i in 0..n {
    acc = acc + a[i] * b[i]
  }
  acc
}

pub fn soa_col_filter_gt_i64(n: usize, col: &[i64], threshold: i64, mask: &mut [u8]) -> usize
  requires n <= col.len
  requires n <= mask.len
{
  let mut kept: usize = 0
  for i in 0..n {
    if col[i] > threshold {
      mask[i] = 1
      kept += 1
    } else {
      mask[i] = 0
    }
  }
  kept
}

pub fn soa_col_filter_range_i64(
  n: usize,
  col: &[i64],
  lo: i64,
  hi: i64,
  mask: &mut [u8],
) -> usize
  requires n <= col.len
  requires n <= mask.len
{
  let mut kept: usize = 0
  for i in 0..n {
    let v = col[i]
    if v >= lo && v <= hi {
      mask[i] = 1
      kept += 1
    } else {
      mask[i] = 0
    }
  }
  kept
}

pub fn soa_col_sum_masked_i64(n: usize, col: &[i64], mask: &[u8]) -> i64
  requires n <= col.len
  requires n <= mask.len
{
  let mut acc: i64 = 0
  for i in 0..n {
    if mask[i] != 0 {
      acc = acc + col[i]
    }
  }
  acc
}

pub fn soa_col_axpy_i64(n: usize, dst: &mut [i64], src: &[i64], k: i64)
  requires n <= dst.len
  requires n <= src.len
{
  for i in 0..n {
    dst[i] = dst[i] + k * src[i]
  }
}

pub fn soa_table4_sum_col(t: &SoaTable4, col_idx: usize, out: &mut i64) -> bool {
  let n = t.n
  if col_idx == 0 {
    let f = t.c0.as_flat()
    if n <= f.len { *out = soa_col_sum_i64(n, f); return true }
    return false
  }
  if col_idx == 1 {
    let f = t.c1.as_flat()
    if n <= f.len { *out = soa_col_sum_i64(n, f); return true }
    return false
  }
  if col_idx == 2 {
    let f = t.c2.as_flat()
    if n <= f.len { *out = soa_col_sum_i64(n, f); return true }
    return false
  }
  if col_idx == 3 {
    let f = t.c3.as_flat()
    if n <= f.len { *out = soa_col_sum_i64(n, f); return true }
    return false
  }
  false
}

pub fn soa_table4_dot_cols(t: &SoaTable4, col_a: usize, col_b: usize, out: &mut i64) -> bool {
  if col_a >= 4 || col_b >= 4 {
    return false
  }
  let n = t.n
  let a = if col_a == 0 { t.c0.as_flat() } else if col_a == 1 { t.c1.as_flat() } else if col_a == 2 { t.c2.as_flat() } else { t.c3.as_flat() }
  let b = if col_b == 0 { t.c0.as_flat() } else if col_b == 1 { t.c1.as_flat() } else if col_b == 2 { t.c2.as_flat() } else { t.c3.as_flat() }
  if n <= a.len && n <= b.len {
    *out = soa_col_dot_i64(n, a, b)
    return true
  }
  false
}

pub fn soa_table4_filter_gt_mask(
  t: &SoaTable4,
  col_idx: usize,
  threshold: i64,
  mask: &mut [u8],
  out_count: &mut usize,
) -> bool {
  if col_idx >= 4 {
    return false
  }
  let n = t.n
  let col = if col_idx == 0 { t.c0.as_flat() } else if col_idx == 1 { t.c1.as_flat() } else if col_idx == 2 { t.c2.as_flat() } else { t.c3.as_flat() }
  if n <= col.len && n <= mask.len {
    *out_count = soa_col_filter_gt_i64(n, col, threshold, mask)
    return true
  }
  false
}

pub fn soa_table4_filter_range_mask(
  t: &SoaTable4,
  col_idx: usize,
  lo: i64,
  hi: i64,
  mask: &mut [u8],
  out_count: &mut usize,
) -> bool {
  if col_idx >= 4 || lo > hi {
    return false
  }
  let n = t.n
  let col = if col_idx == 0 { t.c0.as_flat() } else if col_idx == 1 { t.c1.as_flat() } else if col_idx == 2 { t.c2.as_flat() } else { t.c3.as_flat() }
  if n <= col.len && n <= mask.len {
    *out_count = soa_col_filter_range_i64(n, col, lo, hi, mask)
    return true
  }
  false
}

pub fn soa_table4_sum_col_masked(
  t: &SoaTable4,
  col_idx: usize,
  mask: &[u8],
  out: &mut i64,
) -> bool {
  if col_idx >= 4 {
    return false
  }
  let n = t.n
  let col = if col_idx == 0 { t.c0.as_flat() } else if col_idx == 1 { t.c1.as_flat() } else if col_idx == 2 { t.c2.as_flat() } else { t.c3.as_flat() }
  if n <= col.len && n <= mask.len {
    *out = soa_col_sum_masked_i64(n, col, mask)
    return true
  }
  false
}

pub fn soa_table4_compact_slices(
  n: usize,
  c0: &mut [i64],
  c1: &mut [i64],
  c2: &mut [i64],
  c3: &mut [i64],
  mask: &[u8],
) -> usize
  requires n <= c0.len
  requires n <= c1.len
  requires n <= c2.len
  requires n <= c3.len
  requires n <= mask.len
{
  let mut w: usize = 0
  for i in 0..n {
    if mask[i] != 0 {
      if w < i && w < n {
        c0[w] = c0[i]
        c1[w] = c1[i]
        c2[w] = c2[i]
        c3[w] = c3[i]
      }
      w += 1
    }
  }
  w
}

pub fn soa_table4_compact_by_mask(t: &mut SoaTable4, mask: &[u8]) -> bool {
  let n = t.n
  if mask.len < n {
    t.err = SOA_ERR_LEN_MISMATCH
    return false
  }
  let mut f0 = t.c0.as_flat_mut()
  let mut f1 = t.c1.as_flat_mut()
  let mut f2 = t.c2.as_flat_mut()
  let mut f3 = t.c3.as_flat_mut()
  if n <= f0.len && n <= f1.len && n <= f2.len && n <= f3.len && n <= mask.len {
    t.n = soa_table4_compact_slices(n, f0, f1, f2, f3, mask)
    t.err = SOA_OK
    return true
  }
  t.err = SOA_ERR_CORRUPT_LAYOUT
  false
}
