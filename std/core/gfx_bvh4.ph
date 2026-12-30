// std/core/gfx_bvh4.ph
// Pure safe Phase replacements for runtime/phase_gfx_bvh4_simd.{c,h} + test (-873L C).
// Kernels: slab ray-AABB intersection, 4-ary SoA BVH4 batch ray traversal, SoA broadphase AABB overlap counter.
// 0 unsafe, 0 extern "C".

fn bvh4_min_f32(a: f32, b: f32) -> f32 {
  if a < b { a } else { b }
}

fn bvh4_max_f32(a: f32, b: f32) -> f32 {
  if a > b { a } else { b }
}

// Ray-AABB slab intersection. Returns hit t_entry (>= 0) or -1.0 on miss.
fn bvh4_ray_aabb(
  ox: f32, oy: f32, oz: f32,
  inv_dx: f32, inv_dy: f32, inv_dz: f32,
  t_max: f32,
  mnx: f32, mny: f32, mnz: f32,
  mxx: f32, mxy: f32, mxz: f32
) -> f32 {
  let tx1: f32 = (mnx - ox) * inv_dx
  let tx2: f32 = (mxx - ox) * inv_dx
  let mut tmin: f32 = bvh4_min_f32(tx1, tx2)
  let mut tmax: f32 = bvh4_max_f32(tx1, tx2)

  let ty1: f32 = (mny - oy) * inv_dy
  let ty2: f32 = (mxy - oy) * inv_dy
  tmin = bvh4_max_f32(tmin, bvh4_min_f32(ty1, ty2))
  tmax = bvh4_min_f32(tmax, bvh4_max_f32(ty1, ty2))

  let tz1: f32 = (mnz - oz) * inv_dz
  let tz2: f32 = (mxz - oz) * inv_dz
  tmin = bvh4_max_f32(tmin, bvh4_min_f32(tz1, tz2))
  tmax = bvh4_min_f32(tmax, bvh4_max_f32(tz1, tz2))

  if tmax >= bvh4_max_f32(0.0f32, tmin) && tmin <= t_max {
    bvh4_max_f32(0.0f32, tmin)
  } else {
    -1.0f32
  }
}

fn bvh4_inv_dir(d: f32) -> f32 {
  if d > -1e-12f32 && d < 1e-12f32 {
    if d < 0.0f32 { -1e12f32 } else { 1e12f32 }
  } else {
    1.0f32 / d
  }
}

// 4-ary SoA BVH4 node-packed ray traversal over flat leaf boxes.
// Each node stores 4 child AABBs at index base = node_idx * 4 + slot.
// child_ref[base]: >= 0 internal node index, < 0 leaf (~prim_idx), -2147483648 empty.
fn gfx_bvh4_trace_one(
  node_min_x: &[f32], node_min_y: &[f32], node_min_z: &[f32],
  node_max_x: &[f32], node_max_y: &[f32], node_max_z: &[f32],
  child_ref: &[i32],
  node_count: usize,
  ox: f32, oy: f32, oz: f32,
  dx: f32, dy: f32, dz: f32,
  t_max: f32
) -> i32 {
  if node_count == 0usize { return -1i32 }
  let inv_dx: f32 = bvh4_inv_dir(dx)
  let inv_dy: f32 = bvh4_inv_dir(dy)
  let inv_dz: f32 = bvh4_inv_dir(dz)
  let mut best_t: f32 = t_max
  let mut best_prim: i32 = -1i32
  region st {
    let stack = alloc<i32>(64usize) in st
    let mut sp: usize = 1usize
    stack[0usize] = 0i32
    while sp > 0usize {
      sp = sp - 1usize
      let ni: i32 = stack[sp]
      if ni < 0i32 { continue }
      let nu: usize = ni as usize
      if nu >= node_count { continue }
      let base: usize = nu * 4usize
      let mut slot: usize = 0usize
      while slot < 4usize {
        let idx: usize = base + slot
        if idx < child_ref.len && idx < node_min_x.len && idx < node_min_y.len && idx < node_min_z.len && idx < node_max_x.len && idx < node_max_y.len && idx < node_max_z.len {
          let cref: i32 = child_ref[idx]
          if cref != -2147483648i32 {
            let th: f32 = bvh4_ray_aabb(
              ox, oy, oz, inv_dx, inv_dy, inv_dz, best_t,
              node_min_x[idx], node_min_y[idx], node_min_z[idx],
              node_max_x[idx], node_max_y[idx], node_max_z[idx]
            )
            if th >= 0.0f32 {
              if cref < 0i32 {
                if th <= best_t {
                  best_t = th
                  best_prim = (-1i32) - cref
                }
              } else if sp < 64usize {
                stack[sp] = cref
                sp = sp + 1usize
              }
            }
          }
        }
        slot = slot + 1usize
      }
    }
  }
  best_prim
}

// SoA Broadphase AABB overlap counter (query boxes vs target boxes).
fn gfx_broadphase_overlap(
  q_min_x: &[f32], q_min_y: &[f32], q_min_z: &[f32],
  q_max_x: &[f32], q_max_y: &[f32], q_max_z: &[f32],
  n_queries: usize,
  t_min_x: &[f32], t_min_y: &[f32], t_min_z: &[f32],
  t_max_x: &[f32], t_max_y: &[f32], t_max_z: &[f32],
  n_targets: usize
) -> i64 {
  let mut overlaps: i64 = 0
  let mut q: usize = 0usize
  while q < n_queries && q < q_min_x.len && q < q_min_y.len && q < q_min_z.len && q < q_max_x.len && q < q_max_y.len && q < q_max_z.len {
    let qmnx: f32 = q_min_x[q]; let qmny: f32 = q_min_y[q]; let qmnz: f32 = q_min_z[q]
    let qmxx: f32 = q_max_x[q]; let qmxy: f32 = q_max_y[q]; let qmxz: f32 = q_max_z[q]
    let mut t: usize = 0usize
    while t < n_targets && t < t_min_x.len && t < t_min_y.len && t < t_min_z.len && t < t_max_x.len && t < t_max_y.len && t < t_max_z.len {
      let ox: bool = qmnx <= t_max_x[t] && qmxx >= t_min_x[t]
      let oy: bool = qmny <= t_max_y[t] && qmxy >= t_min_y[t]
      let oz: bool = qmnz <= t_max_z[t] && qmxz >= t_min_z[t]
      if ox && oy && oz {
        overlaps = overlaps + 1
      }
      t = t + 1usize
    }
    q = q + 1usize
  }
  overlaps
}

fn main() -> i64 {
  region r {
    let mut passed: i64 = 0
    // Test 1: Ray-AABB hit vs miss
    let th: f32 = bvh4_ray_aabb(0.0f32, 0.0f32, 0.0f32, 1.0f32, 1e12f32, 1e12f32, 100.0f32, 5.0f32, -1.0f32, -1.0f32, 7.0f32, 1.0f32, 1.0f32)
    let tm: f32 = bvh4_ray_aabb(0.0f32, 10.0f32, 0.0f32, 1.0f32, 1e12f32, 1e12f32, 100.0f32, 5.0f32, -1.0f32, -1.0f32, 7.0f32, 1.0f32, 1.0f32)
    if th == 5.0f32 && tm == -1.0f32 { passed = passed + 1 }

    // Test 2: 1-node 4-ary BVH4 traversal chooses nearest leaf (prim 2 at x=3 over prim 1 at x=8)
    let nmnx = alloc<f32>(4usize) in r
    let nmny = alloc<f32>(4usize) in r
    let nmnz = alloc<f32>(4usize) in r
    let nmxx = alloc<f32>(4usize) in r
    let nmxy = alloc<f32>(4usize) in r
    let nmxz = alloc<f32>(4usize) in r
    let cref = alloc<i32>(4usize) in r
    for i in 0usize..4usize {
      nmnx[i] = 0.0f32; nmny[i] = -1.0f32; nmnz[i] = -1.0f32
      nmxx[i] = 0.0f32; nmxy[i] = 1.0f32; nmxz[i] = 1.0f32
      cref[i] = -2147483648i32
    }
    nmnx[0usize] = 8.0f32; nmxx[0usize] = 9.0f32; cref[0usize] = -2i32 // prim 1
    nmnx[1usize] = 3.0f32; nmxx[1usize] = 4.0f32; cref[1usize] = -3i32 // prim 2
    let hit: i32 = gfx_bvh4_trace_one(nmnx, nmny, nmnz, nmxx, nmxy, nmxz, cref, 1usize, 0.0f32, 0.0f32, 0.0f32, 1.0f32, 0.0f32, 0.0f32, 100.0f32)
    if hit == 2i32 { passed = passed + 1 }

    // Test 3: Broadphase overlap count (2 queries vs 2 targets -> 2 overlaps)
    let qmnx = alloc<f32>(2usize) in r; let qmny = alloc<f32>(2usize) in r; let qmnz = alloc<f32>(2usize) in r
    let qmxx = alloc<f32>(2usize) in r; let qmxy = alloc<f32>(2usize) in r; let qmxz = alloc<f32>(2usize) in r
    let tmnx = alloc<f32>(2usize) in r; let tmny = alloc<f32>(2usize) in r; let tmnz = alloc<f32>(2usize) in r
    let tmxx = alloc<f32>(2usize) in r; let tmxy = alloc<f32>(2usize) in r; let tmxz = alloc<f32>(2usize) in r
    qmnx[0usize] = 0.0f32; qmny[0usize] = 0.0f32; qmnz[0usize] = 0.0f32
    qmxx[0usize] = 2.0f32; qmxy[0usize] = 2.0f32; qmxz[0usize] = 2.0f32
    qmnx[1usize] = 10.0f32; qmny[1usize] = 10.0f32; qmnz[1usize] = 10.0f32
    qmxx[1usize] = 12.0f32; qmxy[1usize] = 12.0f32; qmxz[1usize] = 12.0f32
    tmnx[0usize] = 1.0f32; tmny[0usize] = 1.0f32; tmnz[0usize] = 1.0f32
    tmxx[0usize] = 3.0f32; tmxy[0usize] = 3.0f32; tmxz[0usize] = 3.0f32
    tmnx[1usize] = 1.5f32; tmny[1usize] = 1.5f32; tmnz[1usize] = 1.5f32
    tmxx[1usize] = 2.5f32; tmxy[1usize] = 2.5f32; tmxz[1usize] = 2.5f32
    let ov: i64 = gfx_broadphase_overlap(qmnx, qmny, qmnz, qmxx, qmxy, qmxz, 2usize, tmnx, tmny, tmnz, tmxx, tmxy, tmxz, 2usize)
    if ov == 2 { passed = passed + 1 }

    if passed == 3 {
      println("gfx_bvh4 PASS 3/3")
      0
    } else {
      println("gfx_bvh4 FAIL")
      1
    }
  }
}
