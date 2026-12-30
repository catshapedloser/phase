// std/core/gfx_math.ph
// Pure safe Phase 3D math, frustum culling, mat4 transform, and slab Ray-AABB kernels.
// Replaces runtime/phase_gfx_math_simd.{c,h} (1,234 lines C + 562 lines C test).
// 0 unsafe, 0 extern "C".

fn gfx_abs_f32(x: f32) -> f32 {
  if x < 0.0f32 { return -x }
  x
}

fn gfx_min_f32(a: f32, b: f32) -> f32 {
  if a < b { return a }
  b
}

fn gfx_max_f32(a: f32, b: f32) -> f32 {
  if a > b { return a }
  b
}

// Kernel A: 6-plane frustum culling over SoA center-extent AABBs.
// Plane arrays (nx, ny, nz, d) each have length >= 6.
// Writes 1u8 if visible or 0u8 if culled into out_visible[i]. Returns total visible count.
fn gfx_frustum_cull_aabb(
  nx: &[f32], ny: &[f32], nz: &[f32], d: &[f32],
  cx: &[f32], cy: &[f32], cz: &[f32],
  ex: &[f32], ey: &[f32], ez: &[f32],
  out_visible: &mut [u8],
  count: usize
) -> u64 {
  if nx.len < 6usize || ny.len < 6usize || nz.len < 6usize || d.len < 6usize {
    return 0u64
  }
  let mut anx0: f32 = gfx_abs_f32(nx[0usize]); let mut anx1: f32 = gfx_abs_f32(nx[1usize])
  let mut anx2: f32 = gfx_abs_f32(nx[2usize]); let mut anx3: f32 = gfx_abs_f32(nx[3usize])
  let mut anx4: f32 = gfx_abs_f32(nx[4usize]); let mut anx5: f32 = gfx_abs_f32(nx[5usize])
  let mut any0: f32 = gfx_abs_f32(ny[0usize]); let mut any1: f32 = gfx_abs_f32(ny[1usize])
  let mut any2: f32 = gfx_abs_f32(ny[2usize]); let mut any3: f32 = gfx_abs_f32(ny[3usize])
  let mut any4: f32 = gfx_abs_f32(ny[4usize]); let mut any5: f32 = gfx_abs_f32(ny[5usize])
  let mut anz0: f32 = gfx_abs_f32(nz[0usize]); let mut anz1: f32 = gfx_abs_f32(nz[1usize])
  let mut anz2: f32 = gfx_abs_f32(nz[2usize]); let mut anz3: f32 = gfx_abs_f32(nz[3usize])
  let mut anz4: f32 = gfx_abs_f32(nz[4usize]); let mut anz5: f32 = gfx_abs_f32(nz[5usize])

  let mut vis: u64 = 0u64
  let mut i: usize = 0usize
  while i < count && i < cx.len && i < cy.len && i < cz.len && i < ex.len && i < ey.len && i < ez.len && i < out_visible.len {
    let x: f32 = cx[i]; let y: f32 = cy[i]; let z: f32 = cz[i]
    let rx: f32 = ex[i]; let ry: f32 = ey[i]; let rz: f32 = ez[i]
    let p0: bool = (nx[0usize] * x + ny[0usize] * y + nz[0usize] * z + d[0usize]) + (anx0 * rx + any0 * ry + anz0 * rz) >= 0.0f32
    let p1: bool = (nx[1usize] * x + ny[1usize] * y + nz[1usize] * z + d[1usize]) + (anx1 * rx + any1 * ry + anz1 * rz) >= 0.0f32
    let p2: bool = (nx[2usize] * x + ny[2usize] * y + nz[2usize] * z + d[2usize]) + (anx2 * rx + any2 * ry + anz2 * rz) >= 0.0f32
    let p3: bool = (nx[3usize] * x + ny[3usize] * y + nz[3usize] * z + d[3usize]) + (anx3 * rx + any3 * ry + anz3 * rz) >= 0.0f32
    let p4: bool = (nx[4usize] * x + ny[4usize] * y + nz[4usize] * z + d[4usize]) + (anx4 * rx + any4 * ry + anz4 * rz) >= 0.0f32
    let p5: bool = (nx[5usize] * x + ny[5usize] * y + nz[5usize] * z + d[5usize]) + (anx5 * rx + any5 * ry + anz5 * rz) >= 0.0f32
    if p0 && p1 && p2 && p3 && p4 && p5 {
      out_visible[i] = 1u8
      vis = vis + 1u64
    } else {
      out_visible[i] = 0u8
    }
    i = i + 1usize
  }
  vis
}

// Kernel B: Batch 4x4 row-major perspective/affine matrix transform over SoA 3D points.
fn gfx_transform_points_mat4(
  m: &[f32],
  in_x: &[f32], in_y: &[f32], in_z: &[f32],
  out_x: &mut [f32], out_y: &mut [f32], out_z: &mut [f32], out_w: &mut [f32],
  count: usize
) {
  if m.len < 16usize { return }
  let m0: f32 = m[0usize]; let m1: f32 = m[1usize]; let m2: f32 = m[2usize]; let m3: f32 = m[3usize]
  let m4: f32 = m[4usize]; let m5: f32 = m[5usize]; let m6: f32 = m[6usize]; let m7: f32 = m[7usize]
  let m8: f32 = m[8usize]; let m9: f32 = m[9usize]; let m10: f32 = m[10usize]; let m11: f32 = m[11usize]
  let m12: f32 = m[12usize]; let m13: f32 = m[13usize]; let m14: f32 = m[14usize]; let m15: f32 = m[15usize]
  let mut i: usize = 0usize
  while i < count && i < in_x.len && i < in_y.len && i < in_z.len && i < out_x.len && i < out_y.len && i < out_z.len && i < out_w.len {
    let x: f32 = in_x[i]; let y: f32 = in_y[i]; let z: f32 = in_z[i]
    out_x[i] = m0 * x + m1 * y + m2 * z + m3
    out_y[i] = m4 * x + m5 * y + m6 * z + m7
    out_z[i] = m8 * x + m9 * y + m10 * z + m11
    out_w[i] = m12 * x + m13 * y + m14 * z + m15
    i = i + 1usize
  }
}

// Kernel C: Slab-method Ray-AABB intersection over SoA rays and SoA min-max AABBs.
// Writes 1u8 on hit (entry distance in out_t_hit[i]) or 0u8 on miss (0.0f32). Returns total hits.
fn gfx_ray_aabb_batch(
  ox: &[f32], oy: &[f32], oz: &[f32],
  inv_dx: &[f32], inv_dy: &[f32], inv_dz: &[f32],
  tmin: &[f32], tmax: &[f32],
  min_x: &[f32], min_y: &[f32], min_z: &[f32],
  max_x: &[f32], max_y: &[f32], max_z: &[f32],
  out_hit: &mut [u8],
  out_t_hit: &mut [f32],
  count: usize
) -> u64 {
  let mut hits: u64 = 0u64
  let mut i: usize = 0usize
  while i < count && i < ox.len && i < oy.len && i < oz.len && i < inv_dx.len && i < inv_dy.len && i < inv_dz.len && i < tmin.len && i < tmax.len && i < min_x.len && i < min_y.len && i < min_z.len && i < max_x.len && i < max_y.len && i < max_z.len && i < out_hit.len && i < out_t_hit.len {
    let tx1: f32 = (min_x[i] - ox[i]) * inv_dx[i]
    let tx2: f32 = (max_x[i] - ox[i]) * inv_dx[i]
    let ty1: f32 = (min_y[i] - oy[i]) * inv_dy[i]
    let ty2: f32 = (max_y[i] - oy[i]) * inv_dy[i]
    let tz1: f32 = (min_z[i] - oz[i]) * inv_dz[i]
    let tz2: f32 = (max_z[i] - oz[i]) * inv_dz[i]
    let t_enter: f32 = gfx_max_f32(tmin[i], gfx_max_f32(gfx_min_f32(tx1, tx2), gfx_max_f32(gfx_min_f32(ty1, ty2), gfx_min_f32(tz1, tz2))))
    let t_exit: f32 = gfx_min_f32(tmax[i], gfx_min_f32(gfx_max_f32(tx1, tx2), gfx_min_f32(gfx_max_f32(ty1, ty2), gfx_max_f32(tz1, tz2))))
    if t_exit >= t_enter && t_exit >= 0.0f32 {
      out_hit[i] = 1u8
      out_t_hit[i] = t_enter
      hits = hits + 1u64
    } else {
      out_hit[i] = 0u8
      out_t_hit[i] = 0.0f32
    }
    i = i + 1usize
  }
  hits
}

// Deterministic 64-bit FNV-1a checksum helper (matches phase_gfx_fnv1a_*).
fn gfx_fnv1a_init() -> u64 {
  14695981039346656037u64
}

fn gfx_fnv1a_update(hash: u64, data: &[u8], nbytes: usize) -> u64 {
  let mut h: u64 = hash
  let mut i: usize = 0usize
  while i < nbytes && i < data.len {
    h = h ^ (data[i] as u64)
    h = h * 1099511628211u64
    i = i + 1usize
  }
  h
}

fn main() -> i32 {
  region r {
    let mut pass: i32 = 0i32
    // Frustum: unit cube [-1,1]^3 -> normals +-1, d = 1
    let mut nx = alloc<f32>(6usize) in r
    let mut ny = alloc<f32>(6usize) in r
    let mut nz = alloc<f32>(6usize) in r
    let mut d = alloc<f32>(6usize) in r
    nx[0usize] = 1.0f32; ny[0usize] = 0.0f32; nz[0usize] = 0.0f32; d[0usize] = 1.0f32
    nx[1usize] = -1.0f32; ny[1usize] = 0.0f32; nz[1usize] = 0.0f32; d[1usize] = 1.0f32
    nx[2usize] = 0.0f32; ny[2usize] = 1.0f32; nz[2usize] = 0.0f32; d[2usize] = 1.0f32
    nx[3usize] = 0.0f32; ny[3usize] = -1.0f32; nz[3usize] = 0.0f32; d[3usize] = 1.0f32
    nx[4usize] = 0.0f32; ny[4usize] = 0.0f32; nz[4usize] = 1.0f32; d[4usize] = 1.0f32
    nx[5usize] = 0.0f32; ny[5usize] = 0.0f32; nz[5usize] = -1.0f32; d[5usize] = 1.0f32

    let mut cx = alloc<f32>(4usize) in r
    let mut cy = alloc<f32>(4usize) in r
    let mut cz = alloc<f32>(4usize) in r
    let mut ex = alloc<f32>(4usize) in r
    let mut ey = alloc<f32>(4usize) in r
    let mut ez = alloc<f32>(4usize) in r
    let mut vis = alloc<u8>(4usize) in r
    // 0: inside, 1: outside +x, 2: straddling -x, 3: outside -z
    cx[0usize] = 0.0f32; cy[0usize] = 0.0f32; cz[0usize] = 0.0f32; ex[0usize] = 0.5f32; ey[0usize] = 0.5f32; ez[0usize] = 0.5f32
    cx[1usize] = 3.0f32; cy[1usize] = 0.0f32; cz[1usize] = 0.0f32; ex[1usize] = 0.5f32; ey[1usize] = 0.5f32; ez[1usize] = 0.5f32
    cx[2usize] = -1.2f32; cy[2usize] = 0.0f32; cz[2usize] = 0.0f32; ex[2usize] = 0.5f32; ey[2usize] = 0.5f32; ez[2usize] = 0.5f32
    cx[3usize] = 0.0f32; cy[3usize] = 0.0f32; cz[3usize] = -5.0f32; ex[3usize] = 0.5f32; ey[3usize] = 0.5f32; ez[3usize] = 0.5f32
    let vc: u64 = gfx_frustum_cull_aabb(nx, ny, nz, d, cx, cy, cz, ex, ey, ez, vis, 4usize)
    if vc == 2u64 && vis[0usize] == 1u8 && vis[1usize] == 0u8 && vis[2usize] == 1u8 && vis[3usize] == 0u8 { pass = pass + 1i32 }

    // Mat4 transform: scale(2,3,4) + translate(10,20,30)
    let mut m = alloc<f32>(16usize) in r
    m[0usize] = 2.0f32; m[1usize] = 0.0f32; m[2usize] = 0.0f32; m[3usize] = 10.0f32
    m[4usize] = 0.0f32; m[5usize] = 3.0f32; m[6usize] = 0.0f32; m[7usize] = 20.0f32
    m[8usize] = 0.0f32; m[9usize] = 0.0f32; m[10usize] = 4.0f32; m[11usize] = 30.0f32
    m[12usize] = 0.0f32; m[13usize] = 0.0f32; m[14usize] = 0.0f32; m[15usize] = 1.0f32
    let mut px = alloc<f32>(1usize) in r
    let mut py = alloc<f32>(1usize) in r
    let mut pz = alloc<f32>(1usize) in r
    let mut ox = alloc<f32>(1usize) in r
    let mut oy = alloc<f32>(1usize) in r
    let mut oz = alloc<f32>(1usize) in r
    let mut ow = alloc<f32>(1usize) in r
    px[0usize] = 1.0f32; py[0usize] = 2.0f32; pz[0usize] = 3.0f32
    gfx_transform_points_mat4(m, px, py, pz, ox, oy, oz, ow, 1usize)
    if ox[0usize] == 12.0f32 && oy[0usize] == 26.0f32 && oz[0usize] == 42.0f32 && ow[0usize] == 1.0f32 { pass = pass + 1i32 }

    // Ray-AABB slab: 1 hit (entry at t=4.0), 1 miss
    let mut rox = alloc<f32>(2usize) in r; let mut roy = alloc<f32>(2usize) in r; let mut roz = alloc<f32>(2usize) in r
    let mut idx = alloc<f32>(2usize) in r; let mut idy = alloc<f32>(2usize) in r; let mut idz = alloc<f32>(2usize) in r
    let mut rmin = alloc<f32>(2usize) in r; let mut rmax = alloc<f32>(2usize) in r
    let mut bmnx = alloc<f32>(2usize) in r; let mut bmny = alloc<f32>(2usize) in r; let mut bmnz = alloc<f32>(2usize) in r
    let mut bmxx = alloc<f32>(2usize) in r; let mut bmxy = alloc<f32>(2usize) in r; let mut bmxz = alloc<f32>(2usize) in r
    let mut hit = alloc<u8>(2usize) in r; let mut thit = alloc<f32>(2usize) in r
    rox[0usize] = 0.0f32; roy[0usize] = 0.0f32; roz[0usize] = -5.0f32
    idx[0usize] = 1000000.0f32; idy[0usize] = 1000000.0f32; idz[0usize] = 1.0f32
    rmin[0usize] = 0.0f32; rmax[0usize] = 100.0f32
    bmnx[0usize] = -1.0f32; bmny[0usize] = -1.0f32; bmnz[0usize] = -1.0f32
    bmxx[0usize] = 1.0f32; bmxy[0usize] = 1.0f32; bmxz[0usize] = 1.0f32

    rox[1usize] = 10.0f32; roy[1usize] = 10.0f32; roz[1usize] = -5.0f32
    idx[1usize] = 1000000.0f32; idy[1usize] = 1000000.0f32; idz[1usize] = 1.0f32
    rmin[1usize] = 0.0f32; rmax[1usize] = 100.0f32
    bmnx[1usize] = -1.0f32; bmny[1usize] = -1.0f32; bmnz[1usize] = -1.0f32
    bmxx[1usize] = 1.0f32; bmxy[1usize] = 1.0f32; bmxz[1usize] = 1.0f32

    let hc: u64 = gfx_ray_aabb_batch(rox, roy, roz, idx, idy, idz, rmin, rmax, bmnx, bmny, bmnz, bmxx, bmxy, bmxz, hit, thit, 2usize)
    if hc == 1u64 && hit[0usize] == 1u8 && thit[0usize] == 4.0f32 && hit[1usize] == 0u8 && thit[1usize] == 0.0f32 { pass = pass + 1i32 }

    // FNV-1a empty == offset basis
    let mut bbuf = alloc<u8>(4usize) in r
    bbuf[0usize] = 1u8; bbuf[1usize] = 2u8; bbuf[2usize] = 3u8; bbuf[3usize] = 4u8
    let h0: u64 = gfx_fnv1a_init()
    let h1: u64 = gfx_fnv1a_update(h0, bbuf, 0usize)
    if h1 == 14695981039346656037u64 { pass = pass + 1i32 }

    println("gfx_math PASS {pass}/4")
    if pass == 4i32 { return 0i32 }
    return 1i32
  }
}
