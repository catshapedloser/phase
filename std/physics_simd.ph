// Pure safe Phase replacement for runtime/phase_physics_simd.c (Group 1: alignment, spatial hash, FNV-1a).
// Zero unsafe, zero C externs.

pub fn phase_hash_p1() -> u32 { 73856093u32 }
pub fn phase_hash_p2() -> u32 { 19349663u32 }
pub fn phase_hash_p3() -> u32 { 83492791u32 }
pub fn fnv1a_offset_basis() -> u64 { 14695981039346656037u64 }
pub fn fnv1a_prime() -> u64 { 1099511628211u64 }

pub fn round_up_16(n: u32) -> u32 {
    (n + 15u32) & wrapping_sub(0u32, 16u32)
}

pub fn round_up_64(n: u64) -> u64 {
    (n + 63u64) & wrapping_sub(0u64, 64u64)
}

pub fn next_pow2_u32(v_in: u32) -> u32 {
    if v_in <= 64u32 {
        return 64u32;
    }
    let mut v: u32 = v_in - 1u32;
    v = v | (v >> 1u32);
    v = v | (v >> 2u32);
    v = v | (v >> 4u32);
    v = v | (v >> 8u32);
    v = v | (v >> 16u32);
    v + 1u32
}

pub fn spatial_hash_coords(cx: i32, cy: i32, cz: i32, mask: u32) -> u32 {
    let hx: u32 = wrapping_mul(cx as u32, phase_hash_p1());
    let hy: u32 = wrapping_mul(cy as u32, phase_hash_p2());
    let hz: u32 = wrapping_mul(cz as u32, phase_hash_p3());
    (hx ^ hy ^ hz) & mask
}

pub fn coord_to_cell(p: f64, inv_cell: f64) -> i32 {
    let prod: f64 = p * inv_cell;
    let t: i32 = prod as i32;
    if (t as f64) > prod {
        t - 1i32
    } else {
        t
    }
}

pub fn fnv1a_mix_u32_bits(h_in: u64, bits_in: u32) -> u64 {
    let mut bits: u32 = bits_in;
    // Canonicalize IEEE-754 -0.0f (0x80000000) to +0.0f (0x00000000)
    if bits == 2147483648u32 {
        bits = 0u32;
    }
    let mut h: u64 = h_in;
    let p: u64 = fnv1a_prime();
    let mut b: u32 = 0u32;
    while b < 4u32 {
        let byte: u64 = ((bits >> (b * 8u32)) & 255u32) as u64;
        h = wrapping_mul(h ^ byte, p);
        b = b + 1u32;
    }
    h
}

// Group 2: aligned chunking & semi-implicit Euler + quaternion integration + AABB wall bounce.

pub fn compute_aligned_chunk_start(total: u32, chunk_idx: u32, num_chunks: u32) -> u32 {
    let blocks: u32 = (total + 15u32) / 16u32;
    let b_start: u32 = (blocks * chunk_idx) / num_chunks;
    let s: u32 = b_start * 16u32;
    if s > total { total } else { s }
}

pub fn compute_aligned_chunk_end(total: u32, chunk_idx: u32, num_chunks: u32) -> u32 {
    let blocks: u32 = (total + 15u32) / 16u32;
    let b_end: u32 = (blocks * (chunk_idx + 1u32)) / num_chunks;
    let e: u32 = b_end * 16u32;
    if e > total { total } else { e }
}

pub fn integrate_body_step_f64(
    st: &mut [f64],
    dt: f64,
    gx: f64, gy: f64, gz: f64,
    ldamp: f64, adamp: f64,
    restitution: f64, wall_damp: f64,
    r: f64,
    bmin_x: f64, bmin_y: f64, bmin_z: f64,
    bmax_x: f64, bmax_y: f64, bmax_z: f64
) -> bool {
    // st layout (13 f64): x,y,z, vx,vy,vz, qx,qy,qz,qw, wx,wy,wz
    assert(st.len() >= 13usize);
    let half_dt: f64 = 0.5 * dt;
    let nrest: f64 = 0.0 - restitution;

    let mut vx: f64 = (st[3] + gx * dt) * ldamp;
    let mut vy: f64 = (st[4] + gy * dt) * ldamp;
    let mut vz: f64 = (st[5] + gz * dt) * ldamp;

    let wx: f64 = st[10] * adamp;
    let wy: f64 = st[11] * adamp;
    let wz: f64 = st[12] * adamp;

    let mut x: f64 = st[0] + vx * dt;
    let mut y: f64 = st[1] + vy * dt;
    let mut z: f64 = st[2] + vz * dt;

    let mut qx: f64 = st[6];
    let mut qy: f64 = st[7];
    let mut qz: f64 = st[8];
    let mut qw: f64 = st[9];

    let dqx: f64 = half_dt * ((wx * qw + wy * qz) - wz * qy);
    let dqy: f64 = half_dt * ((wy * qw + wz * qx) - wx * qz);
    let dqz: f64 = half_dt * ((wz * qw + wx * qy) - wy * qx);
    let dqw: f64 = half_dt * (((0.0 - wx * qx) - wy * qy) - wz * qz);

    qx = qx + dqx;
    qy = qy + dqy;
    qz = qz + dqz;
    qw = qw + dqw;

    let qlen_sq: f64 = (qx * qx + qy * qy) + (qz * qz + qw * qw);
    if qlen_sq > 0.000000000001 {
        let inv_qlen: f64 = 1.0 / sqrt(qlen_sq);
        qx = qx * inv_qlen;
        qy = qy * inv_qlen;
        qz = qz * inv_qlen;
        qw = qw * inv_qlen;
    } else {
        qx = 0.0;
        qy = 0.0;
        qz = 0.0;
        qw = 1.0;
    }

    let lo_x: f64 = bmin_x + r;
    let hi_x: f64 = bmax_x - r;
    if x < lo_x {
        x = lo_x;
        if vx < 0.0 {
            vx = vx * nrest;
            vy = vy * wall_damp;
            vz = vz * wall_damp;
        }
    } else if x > hi_x {
        x = hi_x;
        if vx > 0.0 {
            vx = vx * nrest;
            vy = vy * wall_damp;
            vz = vz * wall_damp;
        }
    }

    let lo_y: f64 = bmin_y + r;
    let hi_y: f64 = bmax_y - r;
    if y < lo_y {
        y = lo_y;
        if vy < 0.0 {
            vy = vy * nrest;
            vx = vx * wall_damp;
            vz = vz * wall_damp;
        }
    } else if y > hi_y {
        y = hi_y;
        if vy > 0.0 {
            vy = vy * nrest;
            vx = vx * wall_damp;
            vz = vz * wall_damp;
        }
    }

    let lo_z: f64 = bmin_z + r;
    let hi_z: f64 = bmax_z - r;
    if z < lo_z {
        z = lo_z;
        if vz < 0.0 {
            vz = vz * nrest;
            vx = vx * wall_damp;
            vy = vy * wall_damp;
        }
    } else if z > hi_z {
        z = hi_z;
        if vz > 0.0 {
            vz = vz * nrest;
            vx = vx * wall_damp;
            vy = vy * wall_damp;
        }
    }

    st[0] = x;
    st[1] = y;
    st[2] = z;
    st[3] = vx;
    st[4] = vy;
    st[5] = vz;
    st[6] = qx;
    st[7] = qy;
    st[8] = qz;
    st[9] = qw;
    st[10] = wx;
    st[11] = wy;
    st[12] = wz;
    true
}

// Group 3: sphere-sphere contact impulse, Baumgarte position correction, Coulomb friction & spin.

pub fn pen_slop() -> f64 { 0.001 }
pub fn pen_percent() -> f64 { 0.4 }

pub fn resolve_pair_impulse_f64(
    i: u32,
    j: u32,
    xi: f64, yi: f64, zi: f64,
    vxi: f64, vyi: f64, vzi: f64,
    inv_mi: f64, ri: f64,
    xj: f64, yj: f64, zj: f64,
    vxj: f64, vyj: f64, vzj: f64,
    inv_mj: f64, rj: f64,
    restitution: f64,
    friction: f64,
    out: &mut [f64]
) -> bool {
    // out layout (9 f64): dvx,dvy,dvz, dpx,dpy,dpz, dwx,dwy,dwz (accumulated in place)
    assert(out.len() >= 9usize);
    let dx: f64 = xj - xi;
    let dy: f64 = yj - yi;
    let dz: f64 = zj - zi;
    let r_sum: f64 = ri + rj;
    let dist_sq: f64 = (dx * dx + dy * dy) + dz * dz;
    if dist_sq >= r_sum * r_sum {
        return false;
    }

    let mut nx: f64 = 0.0;
    let mut ny: f64 = 0.0;
    let mut nz: f64 = 0.0;
    let mut dist: f64 = 0.0;
    if dist_sq > 0.000000000001 {
        dist = sqrt(dist_sq);
        let inv_dist: f64 = 1.0 / dist;
        nx = dx * inv_dist;
        ny = dy * inv_dist;
        nz = dz * inv_dist;
    } else {
        dist = 0.0;
        nx = if i < j { 1.0 } else { 0.0 - 1.0 };
        ny = 0.0;
        nz = 0.0;
    }

    let inv_m_sum: f64 = inv_mi + inv_mj;
    let pen: f64 = r_sum - dist;
    let corr: f64 = pen - pen_slop();
    if corr > 0.0 {
        let corr_mag: f64 = corr * pen_percent() * (inv_mi / inv_m_sum);
        out[3] = out[3] - nx * corr_mag;
        out[4] = out[4] - ny * corr_mag;
        out[5] = out[5] - nz * corr_mag;
    }

    let rvx: f64 = vxj - vxi;
    let rvy: f64 = vyj - vyi;
    let rvz: f64 = vzj - vzi;
    let vn: f64 = (rvx * nx + rvy * ny) + rvz * nz;
    if vn < 0.0 {
        let jn: f64 = (0.0 - (1.0 + restitution)) * vn / inv_m_sum;
        let jn_mi: f64 = jn * inv_mi;
        out[0] = out[0] - jn_mi * nx;
        out[1] = out[1] - jn_mi * ny;
        out[2] = out[2] - jn_mi * nz;

        let mut tx: f64 = rvx - vn * nx;
        let mut ty: f64 = rvy - vn * ny;
        let mut tz: f64 = rvz - vn * nz;
        let t_sq: f64 = (tx * tx + ty * ty) + tz * tz;
        if t_sq > 0.000000000001 {
            let inv_t: f64 = 1.0 / sqrt(t_sq);
            tx = tx * inv_t;
            ty = ty * inv_t;
            tz = tz * inv_t;

            let mut jt: f64 = (0.0 - ((rvx * tx + rvy * ty) + rvz * tz)) / inv_m_sum;
            let max_jt: f64 = friction * jn;
            if jt > max_jt {
                jt = max_jt;
            } else if jt < (0.0 - max_jt) {
                jt = 0.0 - max_jt;
            }

            let jt_mi: f64 = jt * inv_mi;
            out[0] = out[0] - jt_mi * tx;
            out[1] = out[1] - jt_mi * ty;
            out[2] = out[2] - jt_mi * tz;

            let cx: f64 = ny * tz - nz * ty;
            let cy: f64 = nz * tx - nx * tz;
            let cz: f64 = nx * ty - ny * tx;
            let safe_r: f64 = if ri > 0.0001 { ri } else { 0.0001 };
            let ang_scale: f64 = (0.0 - jt) * (2.5 * inv_mi / safe_r);
            out[6] = out[6] + ang_scale * cx;
            out[7] = out[7] + ang_scale * cy;
            out[8] = out[8] + ang_scale * cz;
        }
    }
    true
}

// Group 4: full deterministic spatial-hash broadphase + narrowphase + impulse step loop (phase_physics_step_ref).

pub fn wall_fric_scale() -> f64 { 0.1 }

pub fn step_world_f64(
    n: u32,
    hash_size: u32,
    hash_mask: u32,
    dt: f64,
    gx: f64, gy: f64, gz: f64,
    linear_damping: f64,
    angular_damping: f64,
    restitution: f64,
    friction: f64,
    cell_size_in: f64,
    bmin_x: f64, bmin_y: f64, bmin_z: f64,
    bmax_x: f64, bmax_y: f64, bmax_z: f64,
    x: &mut [f64], y: &mut [f64], z: &mut [f64],
    vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
    qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
    wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
    inv_mass: &[f64],
    radius: &[f64],
    body_hash: &mut [u32],
    cell_count: &mut [u32],
    cell_offset: &mut [u32],
    cell_cursor: &mut [u32],
    sorted_ids: &mut [u32],
    acc_dvx: &mut [f64], acc_dvy: &mut [f64], acc_dvz: &mut [f64],
    acc_dpx: &mut [f64], acc_dpy: &mut [f64], acc_dpz: &mut [f64],
    acc_dwx: &mut [f64], acc_dwy: &mut [f64], acc_dwz: &mut [f64]
) -> bool {
    if n == 0u32 || hash_size == 0u32 {
        return false;
    }
    let cell_size: f64 = if cell_size_in > 0.0001 { cell_size_in } else { 1.0 };
    let inv_cell: f64 = 1.0 / cell_size;

    let mut ldamp: f64 = 1.0 - linear_damping * dt;
    if ldamp < 0.0 { ldamp = 0.0; }
    let mut adamp: f64 = 1.0 - angular_damping * dt;
    if adamp < 0.0 { adamp = 0.0; }
    let mut wall_damp: f64 = 1.0 - friction * wall_fric_scale();
    if wall_damp < 0.0 { wall_damp = 0.0; }

    let mut st: [f64; 13] = [0.0; 13];
    let mut i: u32 = 0u32;
    while i < n {
        let iu: usize = i as usize;
        if inv_mass[iu] > 0.0 {
            st[0] = x[iu]; st[1] = y[iu]; st[2] = z[iu];
            st[3] = vx[iu]; st[4] = vy[iu]; st[5] = vz[iu];
            st[6] = qx[iu]; st[7] = qy[iu]; st[8] = qz[iu]; st[9] = qw[iu];
            st[10] = wx[iu]; st[11] = wy[iu]; st[12] = wz[iu];
            let _ok: bool = integrate_body_step_f64(
                &mut st, dt, gx, gy, gz, ldamp, adamp, restitution, wall_damp,
                radius[iu], bmin_x, bmin_y, bmin_z, bmax_x, bmax_y, bmax_z
            );
            x[iu] = st[0]; y[iu] = st[1]; z[iu] = st[2];
            vx[iu] = st[3]; vy[iu] = st[4]; vz[iu] = st[5];
            qx[iu] = st[6]; qy[iu] = st[7]; qz[iu] = st[8]; qw[iu] = st[9];
            wx[iu] = st[10]; wy[iu] = st[11]; wz[iu] = st[12];
        }
        i = i + 1u32;
    }

    // Phase 2A: spatial hash grid counting sort
    let mut b: u32 = 0u32;
    while b < hash_size {
        cell_count[b as usize] = 0u32;
        b = b + 1u32;
    }
    i = 0u32;
    while i < n {
        let iu: usize = i as usize;
        let cx: i32 = coord_to_cell(x[iu], inv_cell);
        let cy: i32 = coord_to_cell(y[iu], inv_cell);
        let cz: i32 = coord_to_cell(z[iu], inv_cell);
        let hh: u32 = spatial_hash_coords(cx, cy, cz, hash_mask);
        body_hash[iu] = hh;
        cell_count[hh as usize] = cell_count[hh as usize] + 1u32;
        i = i + 1u32;
    }
    let mut running: u32 = 0u32;
    b = 0u32;
    while b < hash_size {
        let bu: usize = b as usize;
        cell_offset[bu] = running;
        cell_cursor[bu] = running;
        running = running + cell_count[bu];
        b = b + 1u32;
    }
    cell_offset[hash_size as usize] = running;
    i = 0u32;
    while i < n {
        let iu: usize = i as usize;
        let hh: usize = body_hash[iu] as usize;
        let pos: usize = cell_cursor[hh] as usize;
        cell_cursor[hh] = cell_cursor[hh] + 1u32;
        sorted_ids[pos] = i;
        i = i + 1u32;
    }

    // Phase 2B: 27-neighbor deduplicated broadphase + narrowphase
    let mut uniq_buckets: [u32; 27] = [0u32; 27];
    let mut imp: [f64; 9] = [0.0; 9];
    i = 0u32;
    while i < n {
        let iu: usize = i as usize;
        let inv_mi: f64 = inv_mass[iu];
        if inv_mi <= 0.0 {
            acc_dvx[iu] = 0.0; acc_dvy[iu] = 0.0; acc_dvz[iu] = 0.0;
            acc_dpx[iu] = 0.0; acc_dpy[iu] = 0.0; acc_dpz[iu] = 0.0;
            acc_dwx[iu] = 0.0; acc_dwy[iu] = 0.0; acc_dwz[iu] = 0.0;
        } else {
            let xi: f64 = x[iu]; let yi: f64 = y[iu]; let zi: f64 = z[iu];
            let vxi: f64 = vx[iu]; let vyi: f64 = vy[iu]; let vzi: f64 = vz[iu];
            let ri: f64 = radius[iu];
            let cx: i32 = coord_to_cell(xi, inv_cell);
            let cy: i32 = coord_to_cell(yi, inv_cell);
            let cz: i32 = coord_to_cell(zi, inv_cell);

            let p1: u32 = phase_hash_p1();
            let p2: u32 = phase_hash_p2();
            let p3: u32 = phase_hash_p3();
            let hx0: u32 = wrapping_mul((cx - 1i32) as u32, p1);
            let hy0: u32 = wrapping_mul((cy - 1i32) as u32, p2);
            let hz0: u32 = wrapping_mul((cz - 1i32) as u32, p3);
            let mut uniq_cnt: usize = 0usize;
            let mut hz: u32 = hz0;
            let mut dz_i: i32 = 0i32;
            while dz_i < 3i32 {
                let mut hy: u32 = hy0;
                let mut dy_i: i32 = 0i32;
                while dy_i < 3i32 {
                    let hyz: u32 = hy ^ hz;
                    let mut hx: u32 = hx0;
                    let mut dx_i: i32 = 0i32;
                    while dx_i < 3i32 {
                        let bb: u32 = (hx ^ hyz) & hash_mask;
                        if cell_count[bb as usize] > 0u32 {
                            let mut dup: bool = false;
                            let mut u: usize = 0usize;
                            while u < uniq_cnt {
                                if uniq_buckets[u] == bb {
                                    dup = true;
                                    break;
                                }
                                u = u + 1usize;
                            }
                            if !dup {
                                uniq_buckets[uniq_cnt] = bb;
                                uniq_cnt = uniq_cnt + 1usize;
                            }
                        }
                        hx = wrapping_add(hx, p1);
                        dx_i = dx_i + 1i32;
                    }
                    hy = wrapping_add(hy, p2);
                    dy_i = dy_i + 1i32;
                }
                hz = wrapping_add(hz, p3);
                dz_i = dz_i + 1i32;
            }

            imp[0] = 0.0; imp[1] = 0.0; imp[2] = 0.0;
            imp[3] = 0.0; imp[4] = 0.0; imp[5] = 0.0;
            imp[6] = 0.0; imp[7] = 0.0; imp[8] = 0.0;
            let mut u: usize = 0usize;
            while u < uniq_cnt {
                let bb: usize = uniq_buckets[u] as usize;
                let mut k: u32 = cell_offset[bb];
                let k_end: u32 = cell_offset[bb + 1usize];
                while k < k_end {
                    let j: u32 = sorted_ids[k as usize];
                    if j != i {
                        let ju: usize = j as usize;
                        let xj: f64 = x[ju];
                        let yj: f64 = y[ju];
                        let zj: f64 = z[ju];
                        let dx: f64 = xj - xi;
                        let dy: f64 = yj - yi;
                        let dz: f64 = zj - zi;
                        let rj: f64 = radius[ju];
                        let r_sum: f64 = ri + rj;
                        if ((dx * dx + dy * dy) + dz * dz) < r_sum * r_sum {
                            let _hit: bool = resolve_pair_impulse_f64(
                                i, j,
                                xi, yi, zi, vxi, vyi, vzi, inv_mi, ri,
                                xj, yj, zj, vx[ju], vy[ju], vz[ju], inv_mass[ju], rj,
                                restitution, friction, &mut imp
                            );
                        }
                    }
                    k = k + 1u32;
                }
                u = u + 1usize;
            }
            acc_dvx[iu] = imp[0]; acc_dvy[iu] = imp[1]; acc_dvz[iu] = imp[2];
            acc_dpx[iu] = imp[3]; acc_dpy[iu] = imp[4]; acc_dpz[iu] = imp[5];
            acc_dwx[iu] = imp[6]; acc_dwy[iu] = imp[7]; acc_dwz[iu] = imp[8];
        }
        i = i + 1u32;
    }

    // Phase 3: apply accumulated impulses & positional corrections
    i = 0u32;
    while i < n {
        let iu: usize = i as usize;
        x[iu] = x[iu] + acc_dpx[iu];
        y[iu] = y[iu] + acc_dpy[iu];
        z[iu] = z[iu] + acc_dpz[iu];
        vx[iu] = vx[iu] + acc_dvx[iu];
        vy[iu] = vy[iu] + acc_dvy[iu];
        vz[iu] = vz[iu] + acc_dvz[iu];
        wx[iu] = wx[iu] + acc_dwx[iu];
        wy[iu] = wy[iu] + acc_dwy[iu];
        wz[iu] = wz[iu] + acc_dwz[iu];
        i = i + 1u32;
    }
    true
}
