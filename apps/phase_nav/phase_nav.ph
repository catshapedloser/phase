// phase_nav.ph - Pure-Phase Zero-Unsafe 2D Game & Robotics Pathfinding Engine
// Zero external dependencies (macOS libSystem POSIX syscalls only), zero `unsafe`, pure ASCII source.
//
// Features:
//   - 8-directional octile grid pathfinding with strict no-corner-cutting rule and exact integer
//     scaled costs (cardinal = 10, diagonal = 14).
//   - Octile A* (Hart, Nilsson & Raphael 1968) with generation-stamped O(1)-clear scratch buffers
//     and binary min-heap.
//   - JPS+ (Harabor & Grastien 2011 / Rabin 2015) with parallel `par for` precomputed 8-direction
//     jump-distance grid and O(1) online jump lookups; exact optimal cost parity with Octile A*.
//   - Multi-goal Dijkstra flow-field with O(V) Dial's circular bucket queue (max edge weight 14)
//     and parallel `par for` flow-direction extraction / batch zone solving.
//   - Deterministic multi-agent collision-free crowd routing with strict 0-overlap, 0-wall-hit,
//     and 0-corner-cut verification at every tick.
//   - Pure-Phase 1600x900 RGB8 PNG renderer (RFC 1950 zlib stored blocks + IEEE CRC-32 + Adler-32)
//     in the palette (#070913, #2563eb, #38bdf8, #7c3aed, #a855f7, #22d3ee).
//   - Phase Quantum 24-bit ANSI CLI with `--no-color` and `NO_COLOR` env support, fail-closed
//     map/coord validation (`rc=1` on invalid map/OOB), and `rc=2` on unknown flags.
//
// Usage:
//   phase_nav query <map_spec> <sx> <sy> <gx> <gy> [--algo jps+|astar|both] [--no-color]
//   phase_nav flow  <map_spec> <gx> <gy> [--jobs 1|par] [--no-color]
//   phase_nav crowd <map_spec> <n_agents> <gx> <gy> [--ticks N] [--seed N] [--no-color]
//   phase_nav bench [--mode jps|astar|flow|all] [--queries 2000] [--size 512] [--flow-size 1024]
//                   [--flow-count 15] [--jobs 1|par] [--seed 42] [--no-color]
//   phase_nav render <out.png> [--seed 42] [--no-color]
//   phase_nav selftest [--no-color]

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// Pure Byte, Integer, PRNG & Formatting Helpers (100% par-for safe)
// ============================================================================

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = wrapping_add(x_in, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  return z ^ (z >> 31u64)
}

fn b_byte(buf: &mut [u8], pos: usize, cap: usize, v: u8) -> usize {
  if pos < cap {
    buf[pos] = v
    return pos + 1usize
  }
  return pos
}

fn b_str(buf: &mut [u8], pos: usize, cap: usize, s: str) -> usize {
  let slen: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..slen {
    if p < cap {
      buf[p] = str_byte(s, i)
      p = p + 1usize
    }
  }
  return p
}

fn b_slice(buf: &mut [u8], pos: usize, cap: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  for i in 0usize..len {
    if p < cap {
      buf[p] = src[off + i]
      p = p + 1usize
    }
  }
  return p
}

fn b_u64(buf: &mut [u8], pos: usize, cap: usize, val: u64) -> usize {
  if val == 0u64 {
    return b_byte(buf, pos, cap, 48u8)
  }
  region nr {
    let tmp: &mut [u8] = alloc<u8>(24usize) in nr
    let mut v: u64 = val
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    let mut k: usize = n
    while k > 0usize {
      k = k - 1usize
      p = b_byte(buf, p, cap, tmp[k])
    }
    return p
  }
}

fn b_i64(buf: &mut [u8], pos: usize, cap: usize, val: i64) -> usize {
  if val < 0i64 {
    let p1: usize = b_byte(buf, pos, cap, 45u8)
    let mag: u64 = (0i64 - val) as u64
    return b_u64(buf, p1, cap, mag)
  }
  return b_u64(buf, pos, cap, val as u64)
}

fn b_hex64(buf: &mut [u8], pos: usize, cap: usize, val: u64) -> usize {
  let mut p: usize = pos
  let mut shift: u64 = 60u64
  for _i in 0usize..16usize {
    let nib: u64 = (val >> shift) & 15u64
    let ch: u8 = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    p = b_byte(buf, p, cap, ch)
    if shift >= 4u64 { shift = shift - 4u64 }
  }
  return p
}

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len != slen { return false }
  for i in 0usize..slen {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn slice_starts_with(buf: &[u8], len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len < slen { return false }
  for i in 0usize..slen {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if acc > 900000000000000000u64 { return -1i64 }
    acc = acc * 10u64 + d
  }
  return acc as i64
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if off > buf.len() || len > buf.len() - off {
    let msg: str = "phase_nav error: write slice out of bounds\n"
    let mn: usize = msg.len()
    region er {
      let mut mb = alloc<u8>(mn) in er
      for i in 0usize..mn { mb[i] = str_byte(msg, i) }
      let _e: i64 = write_stderr_bytes(&mb[0usize..mn])
    }
    return false
  }
  let w: i64 = if fd == 2i32 {
    write_stderr_bytes(&buf[off..(off + len)])
  } else {
    write_stdout_bytes(&buf[off..(off + len)])
  }
  w == (len as i64)
}

fn print_str_fd(fd: i32, s: str) -> () {
  region sr {
    let slen: usize = s.len()
    let buf: &mut [u8] = alloc<u8>(slen + 1usize) in sr
    let _p: usize = b_str(buf, 0usize, slen, s)
    let _w: bool = write_all_fd(fd, buf, 0usize, slen)
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn b_ansi_rgb(buf: &mut [u8], pos: usize, cap: usize, color: bool, r: u64, g: u64, b: u64) -> usize {
  if !color { return pos }
  let mut p: usize = b_byte(buf, pos, cap, 27u8)
  p = b_str(buf, p, cap, "[38;2;")
  p = b_u64(buf, p, cap, r)
  p = b_byte(buf, p, cap, 59u8)
  p = b_u64(buf, p, cap, g)
  p = b_byte(buf, p, cap, 59u8)
  p = b_u64(buf, p, cap, b)
  p = b_byte(buf, p, cap, 109u8)
  return p
}

fn b_ansi_reset(buf: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let mut p: usize = b_byte(buf, pos, cap, 27u8)
  p = b_str(buf, p, cap, "[0m")
  return p
}

fn emit_banner(buf: &mut [u8], pos: usize, cap: usize, color: bool, title: str, tag: str) -> usize {
  let mut p: usize = pos
  p = b_ansi_rgb(buf, p, cap, color, 34u64, 211u64, 238u64)
  p = b_str(buf, p, cap, "phase_nav")
  p = b_ansi_reset(buf, p, cap, color)
  p = b_str(buf, p, cap, " | ")
  p = b_ansi_rgb(buf, p, cap, color, 56u64, 189u64, 248u64)
  p = b_str(buf, p, cap, title)
  p = b_ansi_reset(buf, p, cap, color)
  p = b_str(buf, p, cap, " [")
  p = b_ansi_rgb(buf, p, cap, color, 168u64, 85u64, 247u64)
  p = b_str(buf, p, cap, tag)
  p = b_ansi_reset(buf, p, cap, color)
  p = b_str(buf, p, cap, "]\n")
  return p
}

// ============================================================================
// Direction Tables & Octile Heuristic (Strict No-Corner-Cutting, 10/14 costs)
// ============================================================================
// Directions:
//   0 = N  ( 0, -1) cost 10
//   1 = NE ( 1, -1) cost 14
//   2 = E  ( 1,  0) cost 10
//   3 = SE ( 1,  1) cost 14
//   4 = S  ( 0,  1) cost 10
//   5 = SW (-1,  1) cost 14
//   6 = W  (-1,  0) cost 10
//   7 = NW (-1, -1) cost 14

fn dir_dx(d: usize) -> i32 {
  if d == 1usize || d == 2usize || d == 3usize { return 1i32 }
  if d == 5usize || d == 6usize || d == 7usize { return -1i32 }
  return 0i32
}

fn dir_dy(d: usize) -> i32 {
  if d == 0usize || d == 1usize || d == 7usize { return -1i32 }
  if d == 3usize || d == 4usize || d == 5usize { return 1i32 }
  return 0i32
}

fn dir_cost(d: usize) -> u32 {
  if (d & 1usize) == 1usize { return 14u32 }
  return 10u32
}

fn octile_h(x0: i32, y0: i32, x1: i32, y1: i32) -> u32 {
  let dx: i32 = if x0 >= x1 { x0 - x1 } else { x1 - x0 }
  let dy: i32 = if y0 >= y1 { y0 - y1 } else { y1 - y0 }
  let mn: i32 = if dx < dy { dx } else { dy }
  let mx: i32 = if dx > dy { dx } else { dy }
  return ((mn as u32) * 14u32) + (((mx - mn) as u32) * 10u32)
}

fn cell_walkable(grid: &[u8], w: usize, h: usize, x: i32, y: i32) -> bool {
  if x < 0i32 || y < 0i32 { return false }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return false }
  return grid[yu * w + xu] == 0u8
}

fn can_step(grid: &[u8], w: usize, h: usize, x: i32, y: i32, d: usize) -> bool {
  let dx: i32 = dir_dx(d)
  let dy: i32 = dir_dy(d)
  let nx: i32 = x + dx
  let ny: i32 = y + dy
  if !cell_walkable(grid, w, h, nx, ny) { return false }
  if dx != 0i32 && dy != 0i32 {
    if !cell_walkable(grid, w, h, x + dx, y) { return false }
    if !cell_walkable(grid, w, h, x, y + dy) { return false }
  }
  return true
}

// ============================================================================
// Deterministic Map Generators (Bit-Identical Across Phase, C++20 & Python)
// ============================================================================
// Map kinds:
//   0 = dungeon (rooms, pillars, walls, doorways, cross-corridors)
//   1 = office  (office rooms, cubicle blocks, hallways, central atrium)
//   2 = maze    (braided maze with rooms & doorways)
//   3 = open    (all open)
//   4 = corridor (serpentine 3-cell wide corridor)
//   5 = unreachable (solid vertical barrier at x = w/2)
//   6 = 1x1     (single open cell)

fn gen_map_dungeon(grid: &mut [u8], w: usize, h: usize, seed: u64) -> () {
  let total: usize = w * h
  for i in 0usize..total { grid[i] = 0u8 }
  if w <= 2usize || h <= 2usize { return }
  // Outer border walls
  for x in 0usize..w {
    grid[x] = 1u8
    grid[(h - 1usize) * w + x] = 1u8
  }
  for y in 0usize..h {
    grid[y * w] = 1u8
    grid[y * w + (w - 1usize)] = 1u8
  }
  // Room partition walls every 32 cells with wide doorways
  let step: usize = 32usize
  let mut st: u64 = splitmix64(seed ^ 1010101u64)
  let mut rx: usize = step
  while rx + 4usize < w {
    for y in 1usize..(h - 1usize) {
      grid[y * w + rx] = 1u8
    }
    let mut ry: usize = 1usize
    while ry + 8usize < h {
      st = splitmix64(st)
      let door_off: usize = 2usize + ((st % 22u64) as usize)
      let dy0: usize = ry + door_off
      for k in 0usize..5usize {
        if dy0 + k < h - 1usize {
          grid[(dy0 + k) * w + rx] = 0u8
        }
      }
      ry = ry + step
    }
    rx = rx + step
  }
  let mut ry2: usize = step
  while ry2 + 4usize < h {
    for x in 1usize..(w - 1usize) {
      grid[ry2 * w + x] = 1u8
    }
    let mut rx2: usize = 1usize
    while rx2 + 8usize < w {
      st = splitmix64(st)
      let door_off: usize = 2usize + ((st % 22u64) as usize)
      let dx0: usize = rx2 + door_off
      for k in 0usize..5usize {
        if dx0 + k < w - 1usize {
          grid[ry2 * w + (dx0 + k)] = 0u8
        }
      }
      rx2 = rx2 + step
    }
    ry2 = ry2 + step
  }
  // Scattered obstacle pillars & L-blocks inside rooms
  let n_obs: usize = (w * h) / 420usize
  for _o in 0usize..n_obs {
    st = splitmix64(st)
    let ox: usize = 2usize + ((st % ((w - 4usize) as u64)) as usize)
    st = splitmix64(st)
    let oy: usize = 2usize + ((st % ((h - 4usize) as u64)) as usize)
    st = splitmix64(st)
    let bw: usize = 2usize + ((st % 6u64) as usize)
    st = splitmix64(st)
    let bh: usize = 2usize + ((st % 6u64) as usize)
    for dy in 0usize..bh {
      for dx in 0usize..bw {
        if ox + dx < w - 1usize && oy + dy < h - 1usize {
          grid[(oy + dy) * w + (ox + dx)] = 1u8
        }
      }
    }
  }
  // Carve two main diagonal-friendly cross avenues so map stays well-connected
  let mid_y: usize = h / 2usize
  let mid_x: usize = w / 2usize
  for x in 2usize..(w - 2usize) {
    for dy in 0usize..3usize {
      if mid_y + dy < h - 1usize { grid[(mid_y + dy) * w + x] = 0u8 }
    }
  }
  for y in 2usize..(h - 2usize) {
    for dx in 0usize..3usize {
      if mid_x + dx < w - 1usize { grid[y * w + (mid_x + dx)] = 0u8 }
    }
  }
}

fn gen_map_office(grid: &mut [u8], w: usize, h: usize, seed: u64) -> () {
  let total: usize = w * h
  for i in 0usize..total { grid[i] = 0u8 }
  if w <= 2usize || h <= 2usize { return }
  for x in 0usize..w {
    grid[x] = 1u8
    grid[(h - 1usize) * w + x] = 1u8
  }
  for y in 0usize..h {
    grid[y * w] = 1u8
    grid[y * w + (w - 1usize)] = 1u8
  }
  let mut st: u64 = splitmix64(seed ^ 2020202u64)
  // Office cubicle rows every 16 cells with hallways every 64 cells
  let mut y: usize = 8usize
  while y + 6usize < h {
    if (y % 64usize) != 0usize {
      let mut x: usize = 4usize
      while x + 10usize < w {
        if (x % 64usize) > 6usize {
          st = splitmix64(st)
          if (st % 10u64) < 7u64 {
            for k in 0usize..8usize {
              if x + k < w - 2usize { grid[y * w + (x + k)] = 1u8 }
            }
            for k in 0usize..4usize {
              if y + k < h - 2usize { grid[(y + k) * w + x] = 1u8 }
            }
          }
        }
        x = x + 12usize
      }
    }
    y = y + 16usize
  }
}

fn gen_map_maze(grid: &mut [u8], w: usize, h: usize, seed: u64) -> () {
  let total: usize = w * h
  for i in 0usize..total { grid[i] = 1u8 }
  if w <= 2usize || h <= 2usize {
    for i in 0usize..total { grid[i] = 0u8 }
    return
  }
  // Iterative randomized DFS maze on odd coordinates, then braid ~14% of dead-end walls
  // so there are rich loops, shortcuts, and interesting JPS+ jump points.
  let cw: usize = (w - 1usize) / 2usize
  let ch: usize = (h - 1usize) / 2usize
  if cw == 0usize || ch == 0usize {
    for i in 0usize..total { grid[i] = 0u8 }
    return
  }
  let mut st: u64 = splitmix64(seed ^ 3030303u64)
  region mr {
    let stack_x: &mut [usize] = alloc<usize>(cw * ch + 4usize) in mr
    let stack_y: &mut [usize] = alloc<usize>(cw * ch + 4usize) in mr
    let vis: &mut [u8] = alloc<u8>(cw * ch) in mr
    for i in 0usize..(cw * ch) { vis[i] = 0u8 }
    let mut sp: usize = 0usize
    stack_x[0] = 0usize
    stack_y[0] = 0usize
    sp = 1usize
    vis[0] = 1u8
    grid[1usize * w + 1usize] = 0u8

    let nb_x: &mut [usize] = alloc<usize>(4usize) in mr
    let nb_y: &mut [usize] = alloc<usize>(4usize) in mr
    while sp > 0usize {
      let cx: usize = stack_x[sp - 1usize]
      let cy: usize = stack_y[sp - 1usize]
      let mut n_nb: usize = 0usize
      if cx > 0usize && vis[cy * cw + (cx - 1usize)] == 0u8 {
        nb_x[n_nb] = cx - 1usize; nb_y[n_nb] = cy; n_nb = n_nb + 1usize
      }
      if cx + 1usize < cw && vis[cy * cw + (cx + 1usize)] == 0u8 {
        nb_x[n_nb] = cx + 1usize; nb_y[n_nb] = cy; n_nb = n_nb + 1usize
      }
      if cy > 0usize && vis[(cy - 1usize) * cw + cx] == 0u8 {
        nb_x[n_nb] = cx; nb_y[n_nb] = cy - 1usize; n_nb = n_nb + 1usize
      }
      if cy + 1usize < ch && vis[(cy + 1usize) * cw + cx] == 0u8 {
        nb_x[n_nb] = cx; nb_y[n_nb] = cy + 1usize; n_nb = n_nb + 1usize
      }
      if n_nb == 0usize {
        sp = sp - 1usize
      } else {
        st = splitmix64(st)
        let pick: usize = (st % (n_nb as u64)) as usize
        let nx: usize = nb_x[pick]
        let ny: usize = nb_y[pick]
        vis[ny * cw + nx] = 1u8
        let gx0: usize = cx * 2usize + 1usize
        let gy0: usize = cy * 2usize + 1usize
        let gx1: usize = nx * 2usize + 1usize
        let gy1: usize = ny * 2usize + 1usize
        grid[gy1 * w + gx1] = 0u8
        grid[((gy0 + gy1) / 2usize) * w + ((gx0 + gx1) / 2usize)] = 0u8
        stack_x[sp] = nx
        stack_y[sp] = ny
        sp = sp + 1usize
      }
    }
  }
  // Carve a few open quantum chambers and braid loops for diagonals + JPS+ jumps
  let n_rooms: usize = if w >= 64usize && h >= 48usize { 10usize } else { 2usize }
  for _r in 0usize..n_rooms {
    st = splitmix64(st)
    let rw: usize = 6usize + ((st % 10u64) as usize)
    st = splitmix64(st)
    let rh: usize = 5usize + ((st % 8u64) as usize)
    if w > rw + 4usize && h > rh + 4usize {
      st = splitmix64(st)
      let rx: usize = 2usize + ((st % ((w - rw - 4usize) as u64)) as usize)
      st = splitmix64(st)
      let ry: usize = 2usize + ((st % ((h - rh - 4usize) as u64)) as usize)
      for dy in 0usize..rh {
        for dx in 0usize..rw {
          grid[(ry + dy) * w + (rx + dx)] = 0u8
        }
      }
    }
  }
  for y in 2usize..(h - 2usize) {
    for x in 2usize..(w - 2usize) {
      if grid[y * w + x] == 1u8 {
        st = splitmix64(st)
        if (st % 100u64) < 12u64 {
          grid[y * w + x] = 0u8
        }
      }
    }
  }
}

fn gen_map_corridor(grid: &mut [u8], w: usize, h: usize) -> () {
  let total: usize = w * h
  for i in 0usize..total { grid[i] = 1u8 }
  if w <= 2usize || h <= 2usize {
    for i in 0usize..total { grid[i] = 0u8 }
    return
  }
  let mut y: usize = 1usize
  let mut dir_right: bool = true
  while y + 1usize < h {
    for x in 1usize..(w - 1usize) {
      grid[y * w + x] = 0u8
    }
    if y + 3usize < h {
      let cx: usize = if dir_right { w - 2usize } else { 1usize }
      grid[(y + 1usize) * w + cx] = 0u8
      grid[(y + 2usize) * w + cx] = 0u8
    }
    dir_right = !dir_right
    y = y + 3usize
  }
}

fn gen_map_unreachable(grid: &mut [u8], w: usize, h: usize) -> () {
  let total: usize = w * h
  for i in 0usize..total { grid[i] = 0u8 }
  if w >= 3usize {
    let mid: usize = w / 2usize
    for y in 0usize..h {
      grid[y * w + mid] = 1u8
    }
  }
}

fn generate_map(kind: i32, w: usize, h: usize, seed: u64, grid: &mut [u8]) -> () {
  if kind == 0i32 { gen_map_dungeon(grid, w, h, seed) }
  else if kind == 1i32 { gen_map_office(grid, w, h, seed) }
  else if kind == 2i32 { gen_map_maze(grid, w, h, seed) }
  else if kind == 3i32 {
    for i in 0usize..(w * h) { grid[i] = 0u8 }
  }
  else if kind == 4i32 { gen_map_corridor(grid, w, h) }
  else if kind == 5i32 { gen_map_unreachable(grid, w, h) }
  else {
    for i in 0usize..(w * h) { grid[i] = 0u8 }
  }
}

// ============================================================================
// ASCII Map File Loader (Fail-Closed on Invalid/Empty/Non-Rectangular Maps)
// ============================================================================

fn load_ascii_map_dims(path_z: &[u8], out_wh: &mut [usize]) -> i32 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i32 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i32 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || st_f[4usize] == 0u64 || st_f[4usize] > 67108864u64 {
    let _c: i32 = close_fd(fd)
    return -2i32
  }
  let n: usize = st_f[4usize] as usize
  region lr {
    let buf: &mut [u8] = alloc<u8>(n) in lr
    let mut got: usize = 0usize
    while got < n {
      let r: i64 = read_fd_range(fd, &mut buf[got..n], n - got)
      if r <= 0i64 { break }
      got = got + (r as usize)
    }
    let _c: i32 = close_fd(fd)
    if got != n { return -3i32 }
    let mut w: usize = 0usize
    let mut h: usize = 0usize
    let mut cur: usize = 0usize
    for i in 0usize..n {
      let ch: u8 = buf[i]
      if ch == 13u8 { continue }
      if ch == 10u8 {
        if cur > 0usize {
          if w == 0usize { w = cur }
          else if cur != w { return -4i32 }
          h = h + 1usize
          cur = 0usize
        }
      } else if ch == 46u8 || ch == 32u8 || ch == 35u8 || ch == 64u8 || ch == 84u8 {
        cur = cur + 1usize
      } else {
        return -5i32
      }
    }
    if cur > 0usize {
      if w == 0usize { w = cur }
      else if cur != w { return -4i32 }
      h = h + 1usize
    }
    if w == 0usize || h == 0usize { return -6i32 }
    out_wh[0] = w
    out_wh[1] = h
    return 0i32
  }
}

fn load_ascii_map_data(path_z: &[u8], w: usize, h: usize, grid: &mut [u8]) -> i32 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i32 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i32 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || st_f[4usize] == 0u64 {
    let _c: i32 = close_fd(fd)
    return -2i32
  }
  let n: usize = st_f[4usize] as usize
  region lr {
    let buf: &mut [u8] = alloc<u8>(n) in lr
    let mut got: usize = 0usize
    while got < n {
      let r: i64 = read_fd_range(fd, &mut buf[got..n], n - got)
      if r <= 0i64 { break }
      got = got + (r as usize)
    }
    let _c: i32 = close_fd(fd)
    let mut row: usize = 0usize
    let mut col: usize = 0usize
    for i in 0usize..n {
      let ch: u8 = buf[i]
      if ch == 13u8 { continue }
      if ch == 10u8 {
        if col > 0usize {
          row = row + 1usize
          col = 0usize
        }
      } else {
        if row < h && col < w {
          grid[row * w + col] = if ch == 46u8 || ch == 32u8 { 0u8 } else { 1u8 }
        }
        col = col + 1usize
      }
    }
    return 0i32
  }
}

// ============================================================================
// Binary Min-Heap (u64 key = (f << 32) | node_idx)
// ============================================================================

fn heap_push_u64(heap: &mut [u64], hlen: &mut [usize], key: u64) -> () {
  let mut idx: usize = hlen[0]
  heap[idx] = key
  hlen[0] = idx + 1usize
  while idx > 0usize {
    let p: usize = (idx - 1usize) >> 1usize
    if heap[idx] < heap[p] {
      let tmp: u64 = heap[idx]
      heap[idx] = heap[p]
      heap[p] = tmp
      idx = p
    } else {
      break
    }
  }
}

fn heap_pop_u64(heap: &mut [u64], hlen: &mut [usize]) -> u64 {
  let top: u64 = heap[0]
  let n: usize = hlen[0] - 1usize
  hlen[0] = n
  if n > 0usize {
    heap[0] = heap[n]
    let mut idx: usize = 0usize
    while true {
      let l: usize = (idx << 1usize) + 1usize
      if l >= n { break }
      let r: usize = l + 1usize
      let mut best: usize = l
      if r < n && heap[r] < heap[l] { best = r }
      if heap[best] < heap[idx] {
        let tmp: u64 = heap[idx]
        heap[idx] = heap[best]
        heap[best] = tmp
        idx = best
      } else {
        break
      }
    }
  }
  return top
}

// ============================================================================
// Algorithm 1: Exact Octile A* (Strict No-Corner-Cutting, 10/14 costs)
// ============================================================================

fn astar_search(
  grid: &[u8],
  w: usize,
  h: usize,
  sx: i32,
  sy: i32,
  gx: i32,
  gy: i32,
  g_score: &mut [u32],
  stamp: &mut [u32],
  closed: &mut [u32],
  parent: &mut [i32],
  heap: &mut [u64],
  hlen: &mut [usize],
  cur_stamp: u32,
  out_expanded: &mut [u64]
) -> i64 {
  if !cell_walkable(grid, w, h, sx, sy) || !cell_walkable(grid, w, h, gx, gy) {
    out_expanded[0] = 0u64
    return -1i64
  }
  if sx == gx && sy == gy {
    out_expanded[0] = 0u64
    return 0i64
  }
  let s_idx: usize = (sy as usize) * w + (sx as usize)
  let g_idx: usize = (gy as usize) * w + (gx as usize)
  g_score[s_idx] = 0u32
  stamp[s_idx] = cur_stamp
  parent[s_idx] = -1i32
  hlen[0] = 0usize
  let h0: u64 = octile_h(sx, sy, gx, gy) as u64
  heap_push_u64(heap, hlen, (h0 << 32u64) | (s_idx as u64))

  let mut expanded: u64 = 0u64
  let wi: i32 = w as i32
  let hi: i32 = h as i32

  while hlen[0] > 0usize {
    let entry: u64 = heap_pop_u64(heap, hlen)
    let u: usize = (entry & 4294967295u64) as usize
    if closed[u] == cur_stamp { continue }
    closed[u] = cur_stamp
    if u == g_idx {
      out_expanded[0] = expanded
      return g_score[u] as i64
    }
    expanded = expanded + 1u64
    let ux: i32 = (u % w) as i32
    let uy: i32 = (u / w) as i32
    let gu: u32 = g_score[u]

    let open_n: bool = uy > 0i32 && grid[u - w] == 0u8
    let open_s: bool = uy + 1i32 < hi && grid[u + w] == 0u8
    let open_w: bool = ux > 0i32 && grid[u - 1usize] == 0u8
    let open_e: bool = ux + 1i32 < wi && grid[u + 1usize] == 0u8

    // Cardinal neighbors (cost 10)
    if open_n {
      let v: usize = u - w
      if closed[v] != cur_stamp {
        let ng: u32 = gu + 10u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux, uy - 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_s {
      let v: usize = u + w
      if closed[v] != cur_stamp {
        let ng: u32 = gu + 10u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux, uy + 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_w {
      let v: usize = u - 1usize
      if closed[v] != cur_stamp {
        let ng: u32 = gu + 10u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux - 1i32, uy, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_e {
      let v: usize = u + 1usize
      if closed[v] != cur_stamp {
        let ng: u32 = gu + 10u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux + 1i32, uy, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }

    // Diagonal neighbors (cost 14, strict no-corner-cutting)
    if open_n && open_e {
      let v: usize = u - w + 1usize
      if grid[v] == 0u8 && closed[v] != cur_stamp {
        let ng: u32 = gu + 14u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux + 1i32, uy - 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_s && open_e {
      let v: usize = u + w + 1usize
      if grid[v] == 0u8 && closed[v] != cur_stamp {
        let ng: u32 = gu + 14u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux + 1i32, uy + 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_s && open_w {
      let v: usize = u + w - 1usize
      if grid[v] == 0u8 && closed[v] != cur_stamp {
        let ng: u32 = gu + 14u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux - 1i32, uy + 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
    if open_n && open_w {
      let v: usize = u - w - 1usize
      if grid[v] == 0u8 && closed[v] != cur_stamp {
        let ng: u32 = gu + 14u32
        if stamp[v] != cur_stamp || ng < g_score[v] {
          g_score[v] = ng
          stamp[v] = cur_stamp
          parent[v] = u as i32
          let f: u64 = (ng + octile_h(ux - 1i32, uy - 1i32, gx, gy)) as u64
          heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
        }
      }
    }
  }
  out_expanded[0] = expanded
  return -1i64
}

// ============================================================================
// Algorithm 2: JPS+ Precomputation & O(1) Online Search
// (Harabor & Grastien 2011 / Rabin 2015, strict no-corner-cutting)
// ============================================================================
// Primary jump point bitmask per cell (u8):
//   bit 0 (1): primary JP when arriving moving N (from S)
//   bit 2 (4): primary JP when arriving moving E (from W)
//   bit 4 (16): primary JP when arriving moving S (from N)
//   bit 6 (64): primary JP when arriving moving W (from E)

fn compute_primary_jp_row(grid: &[u8], w: usize, h: usize, y: usize, pjp: &mut [u8]) -> () {
  let yi: i32 = y as i32
  for x in 0usize..w {
    let idx: usize = y * w + x
    if grid[idx] != 0u8 {
      pjp[idx] = 0u8
      continue
    }
    let xi: i32 = x as i32
    let mut mask: u8 = 0u8
    let open_n: bool = cell_walkable(grid, w, h, xi, yi - 1i32)
    let open_s: bool = cell_walkable(grid, w, h, xi, yi + 1i32)
    let open_w: bool = cell_walkable(grid, w, h, xi - 1i32, yi)
    let open_e: bool = cell_walkable(grid, w, h, xi + 1i32, yi)
    let open_nw: bool = cell_walkable(grid, w, h, xi - 1i32, yi - 1i32)
    let open_ne: bool = cell_walkable(grid, w, h, xi + 1i32, yi - 1i32)
    let open_sw: bool = cell_walkable(grid, w, h, xi - 1i32, yi + 1i32)
    let open_se: bool = cell_walkable(grid, w, h, xi + 1i32, yi + 1i32)

    // Arriving moving E (from W)
    if open_w && ((!open_nw && open_n) || (!open_sw && open_s)) { mask = mask | 4u8 }
    // Arriving moving W (from E)
    if open_e && ((!open_ne && open_n) || (!open_se && open_s)) { mask = mask | 64u8 }
    // Arriving moving S (from N)
    if open_n && ((!open_nw && open_w) || (!open_ne && open_e)) { mask = mask | 16u8 }
    // Arriving moving N (from S)
    if open_s && ((!open_sw && open_w) || (!open_se && open_e)) { mask = mask | 1u8 }
    pjp[idx] = mask
  }
}

fn jps_precompute_horiz_row(grid: &[u8], pjp: &[u8], w: usize, y: usize, jump: &mut [i16]) -> () {
  // Moving W (dir 6): scan left to right
  let mut cnt_w: i32 = -1i32
  let mut jp_w: bool = false
  for x in 0usize..w {
    let idx: usize = y * w + x
    if grid[idx] != 0u8 {
      jump[idx * 8usize + 6usize] = 0i16
      cnt_w = -1i32
      jp_w = false
    } else {
      cnt_w = cnt_w + 1i32
      if jp_w {
        jump[idx * 8usize + 6usize] = cnt_w as i16
      } else {
        jump[idx * 8usize + 6usize] = (0i32 - cnt_w) as i16
      }
      if (pjp[idx] & 64u8) != 0u8 {
        cnt_w = 0i32
        jp_w = true
      }
    }
  }
  // Moving E (dir 2): scan right to left
  let mut cnt_e: i32 = -1i32
  let mut jp_e: bool = false
  let mut xr: usize = w
  while xr > 0usize {
    xr = xr - 1usize
    let idx: usize = y * w + xr
    if grid[idx] != 0u8 {
      jump[idx * 8usize + 2usize] = 0i16
      cnt_e = -1i32
      jp_e = false
    } else {
      cnt_e = cnt_e + 1i32
      if jp_e {
        jump[idx * 8usize + 2usize] = cnt_e as i16
      } else {
        jump[idx * 8usize + 2usize] = (0i32 - cnt_e) as i16
      }
      if (pjp[idx] & 4u8) != 0u8 {
        cnt_e = 0i32
        jp_e = true
      }
    }
  }
}

fn jps_precompute_vert_col(grid: &[u8], pjp: &[u8], w: usize, h: usize, x: usize, jump: &mut [i16]) -> () {
  // Moving N (dir 0): scan top to bottom
  let mut cnt_n: i32 = -1i32
  let mut jp_n: bool = false
  for y in 0usize..h {
    let idx: usize = y * w + x
    if grid[idx] != 0u8 {
      jump[idx * 8usize + 0usize] = 0i16
      cnt_n = -1i32
      jp_n = false
    } else {
      cnt_n = cnt_n + 1i32
      if jp_n {
        jump[idx * 8usize + 0usize] = cnt_n as i16
      } else {
        jump[idx * 8usize + 0usize] = (0i32 - cnt_n) as i16
      }
      if (pjp[idx] & 1u8) != 0u8 {
        cnt_n = 0i32
        jp_n = true
      }
    }
  }
  // Moving S (dir 4): scan bottom to top
  let mut cnt_s: i32 = -1i32
  let mut jp_s: bool = false
  let mut yr: usize = h
  while yr > 0usize {
    yr = yr - 1usize
    let idx: usize = yr * w + x
    if grid[idx] != 0u8 {
      jump[idx * 8usize + 4usize] = 0i16
      cnt_s = -1i32
      jp_s = false
    } else {
      cnt_s = cnt_s + 1i32
      if jp_s {
        jump[idx * 8usize + 4usize] = cnt_s as i16
      } else {
        jump[idx * 8usize + 4usize] = (0i32 - cnt_s) as i16
      }
      if (pjp[idx] & 16u8) != 0u8 {
        cnt_s = 0i32
        jp_s = true
      }
    }
  }
}

fn jps_precompute(grid: &[u8], w: usize, h: usize, jump: &mut [i16], _use_par: bool) -> () {
  region pr {
    let pjp: &mut [u8] = alloc<u8>(w * h) in pr
    let cnt_n: &mut [i32] = alloc<i32>(w) in pr
    let jp_n: &mut [u8] = alloc<u8>(w) in pr
    let cnt_s: &mut [i32] = alloc<i32>(w) in pr
    let jp_s: &mut [u8] = alloc<u8>(w) in pr
    for x in 0usize..w {
      cnt_n[x] = -1i32
      jp_n[x] = 0u8
      cnt_s[x] = -1i32
      jp_s[x] = 0u8
    }

    // Pass 1 (top-to-bottom, row-major): pjp + N(0) + W(6) + NW(7) + NE(1) + E(2)
    // Eliminates column-major cache misses and per-row temporary allocations.
    for y in 0usize..h {
      let yi: i32 = y as i32
      let row_base: usize = y * w
      let mut cnt_w: i32 = -1i32
      let mut jp_w: bool = false
      for x in 0usize..w {
        let idx: usize = row_base + x
        let jbase: usize = idx * 8usize
        if grid[idx] != 0u8 {
          pjp[idx] = 0u8
          jump[jbase + 0usize] = 0i16
          jump[jbase + 6usize] = 0i16
          jump[jbase + 7usize] = 0i16
          jump[jbase + 1usize] = 0i16
          cnt_n[x] = -1i32
          jp_n[x] = 0u8
          cnt_w = -1i32
          jp_w = false
        } else {
          let xi: i32 = x as i32
          let mut mask: u8 = 0u8
          let open_n: bool = y > 0usize && grid[idx - w] == 0u8
          let open_s: bool = y + 1usize < h && grid[idx + w] == 0u8
          let open_w: bool = x > 0usize && grid[idx - 1usize] == 0u8
          let open_e: bool = x + 1usize < w && grid[idx + 1usize] == 0u8
          let open_nw: bool = open_n && open_w && grid[idx - w - 1usize] == 0u8
          let open_ne: bool = open_n && open_e && grid[idx - w + 1usize] == 0u8
          let open_sw: bool = open_s && open_w && grid[idx + w - 1usize] == 0u8
          let open_se: bool = open_s && open_e && grid[idx + w + 1usize] == 0u8
          if open_w && ((!open_nw && open_n) || (!open_sw && open_s)) { mask = mask | 4u8 }
          if open_e && ((!open_ne && open_n) || (!open_se && open_s)) { mask = mask | 64u8 }
          if open_n && ((!open_nw && open_w) || (!open_ne && open_e)) { mask = mask | 16u8 }
          if open_s && ((!open_sw && open_w) || (!open_se && open_e)) { mask = mask | 1u8 }
          pjp[idx] = mask
          let _u_xi: i32 = xi
          let _u_yi: i32 = yi

          // N (dir 0)
          let cn: i32 = cnt_n[x] + 1i32
          cnt_n[x] = cn
          jump[jbase + 0usize] = if jp_n[x] != 0u8 { cn as i16 } else { (0i32 - cn) as i16 }
          if (mask & 1u8) != 0u8 {
            cnt_n[x] = 0i32
            jp_n[x] = 1u8
          }

          // W (dir 6)
          cnt_w = cnt_w + 1i32
          jump[jbase + 6usize] = if jp_w { cnt_w as i16 } else { (0i32 - cnt_w) as i16 }
          if (mask & 64u8) != 0u8 {
            cnt_w = 0i32
            jp_w = true
          }

          // NW (dir 7)
          if !open_nw {
            jump[jbase + 7usize] = 0i16
          } else {
            let nbase: usize = (idx - w - 1usize) * 8usize
            if jump[nbase + 0usize] > 0i16 || jump[nbase + 6usize] > 0i16 {
              jump[jbase + 7usize] = 1i16
            } else {
              let prev: i16 = jump[nbase + 7usize]
              jump[jbase + 7usize] = if prev > 0i16 { prev + 1i16 } else { prev - 1i16 }
            }
          }

          // NE (dir 1): row y-1 is complete so dir 0, dir 2, dir 1 at idx-w+1 are ready
          if !open_ne {
            jump[jbase + 1usize] = 0i16
          } else {
            let nbase: usize = (idx - w + 1usize) * 8usize
            if jump[nbase + 0usize] > 0i16 || jump[nbase + 2usize] > 0i16 {
              jump[jbase + 1usize] = 1i16
            } else {
              let prev: i16 = jump[nbase + 1usize]
              jump[jbase + 1usize] = if prev > 0i16 { prev + 1i16 } else { prev - 1i16 }
            }
          }
        }
      }

      // E (dir 2) right-to-left on same L1-hot row
      let mut cnt_e: i32 = -1i32
      let mut jp_e: bool = false
      let mut xr: usize = w
      while xr > 0usize {
        xr = xr - 1usize
        let idx: usize = row_base + xr
        let jbase: usize = idx * 8usize
        if grid[idx] != 0u8 {
          jump[jbase + 2usize] = 0i16
          cnt_e = -1i32
          jp_e = false
        } else {
          cnt_e = cnt_e + 1i32
          jump[jbase + 2usize] = if jp_e { cnt_e as i16 } else { (0i32 - cnt_e) as i16 }
          if (pjp[idx] & 4u8) != 0u8 {
            cnt_e = 0i32
            jp_e = true
          }
        }
      }
    }

    // Pass 2 (bottom-to-top, row-major): S(4) + SW(5) + SE(3)
    let mut yr: usize = h
    while yr > 0usize {
      yr = yr - 1usize
      let row_base: usize = yr * w
      for x in 0usize..w {
        let idx: usize = row_base + x
        let jbase: usize = idx * 8usize
        if grid[idx] != 0u8 {
          jump[jbase + 4usize] = 0i16
          jump[jbase + 5usize] = 0i16
          jump[jbase + 3usize] = 0i16
          cnt_s[x] = -1i32
          jp_s[x] = 0u8
        } else {
          // S (dir 4)
          let cs: i32 = cnt_s[x] + 1i32
          cnt_s[x] = cs
          jump[jbase + 4usize] = if jp_s[x] != 0u8 { cs as i16 } else { (0i32 - cs) as i16 }
          if (pjp[idx] & 16u8) != 0u8 {
            cnt_s[x] = 0i32
            jp_s[x] = 1u8
          }

          let open_s: bool = yr + 1usize < h && grid[idx + w] == 0u8
          // SW (dir 5)
          if x == 0usize || !open_s || grid[idx - 1usize] != 0u8 || grid[idx + w - 1usize] != 0u8 {
            jump[jbase + 5usize] = 0i16
          } else {
            let nbase: usize = (idx + w - 1usize) * 8usize
            if jump[nbase + 4usize] > 0i16 || jump[nbase + 6usize] > 0i16 {
              jump[jbase + 5usize] = 1i16
            } else {
              let prev: i16 = jump[nbase + 5usize]
              jump[jbase + 5usize] = if prev > 0i16 { prev + 1i16 } else { prev - 1i16 }
            }
          }

          // SE (dir 3)
          if x + 1usize >= w || !open_s || grid[idx + 1usize] != 0u8 || grid[idx + w + 1usize] != 0u8 {
            jump[jbase + 3usize] = 0i16
          } else {
            let nbase: usize = (idx + w + 1usize) * 8usize
            if jump[nbase + 4usize] > 0i16 || jump[nbase + 2usize] > 0i16 {
              jump[jbase + 3usize] = 1i16
            } else {
              let prev: i16 = jump[nbase + 3usize]
              jump[jbase + 3usize] = if prev > 0i16 { prev + 1i16 } else { prev - 1i16 }
            }
          }
        }
      }
    }
  }
}

fn jps_try_dir(
  jump: &[i16],
  w: usize,
  u: usize,
  ux: i32,
  uy: i32,
  gu: u32,
  gx: i32,
  gy: i32,
  d: usize,
  g_score: &mut [u32],
  stamp: &mut [u32],
  closed: &mut [u32],
  parent: &mut [i32],
  pdir_arr: &mut [u8],
  heap: &mut [u64],
  hlen: &mut [usize],
  cur_stamp: u32
) -> () {
  let dist_i: i32 = jump[u * 8usize + d] as i32
  let max_open: i32 = if dist_i > 0i32 { dist_i } else { 0i32 - dist_i }
  if max_open == 0i32 { return }
  let dx: i32 = dir_dx(d)
  let dy: i32 = dir_dy(d)
  let mut step: i32 = 0i32

  if (d & 1usize) == 0usize {
    // Cardinal ray
    let mut hit_goal: bool = false
    if dx != 0i32 && uy == gy {
      let gdist: i32 = (gx - ux) * dx
      if gdist > 0i32 && gdist <= max_open {
        step = gdist
        hit_goal = true
      }
    } else if dy != 0i32 && ux == gx {
      let gdist: i32 = (gy - uy) * dy
      if gdist > 0i32 && gdist <= max_open {
        step = gdist
        hit_goal = true
      }
    }
    if !hit_goal {
      if dist_i > 0i32 { step = dist_i } else { return }
    }
  } else {
    // Diagonal ray
    let ddx: i32 = (gx - ux) * dx
    let ddy: i32 = (gy - uy) * dy
    let mut hit_align: bool = false
    if ddx > 0i32 && ddy > 0i32 {
      let align_d: i32 = if ddx < ddy { ddx } else { ddy }
      if align_d <= max_open && (dist_i <= 0i32 || align_d < dist_i) {
        step = align_d
        hit_align = true
      }
    }
    if !hit_align {
      if dist_i > 0i32 { step = dist_i } else { return }
    }
  }

  let nx: i32 = ux + dx * step
  let ny: i32 = uy + dy * step
  let v: usize = (ny as usize) * w + (nx as usize)
  if closed[v] == cur_stamp { return }
  let ng: u32 = gu + ((step as u32) * dir_cost(d))
  if stamp[v] != cur_stamp || ng < g_score[v] {
    g_score[v] = ng
    stamp[v] = cur_stamp
    parent[v] = u as i32
    pdir_arr[v] = d as u8
    let f: u64 = (ng + octile_h(nx, ny, gx, gy)) as u64
    heap_push_u64(heap, hlen, (f << 32u64) | (v as u64))
  }
}

fn jps_plus_search(
  grid: &[u8],
  jump: &[i16],
  w: usize,
  h: usize,
  sx: i32,
  sy: i32,
  gx: i32,
  gy: i32,
  g_score: &mut [u32],
  stamp: &mut [u32],
  parent: &mut [i32],
  pdir_arr: &mut [u8],
  heap: &mut [u64],
  hlen: &mut [usize],
  cur_stamp: u32,
  out_expanded: &mut [u64]
) -> i64 {
  if !cell_walkable(grid, w, h, sx, sy) || !cell_walkable(grid, w, h, gx, gy) {
    out_expanded[0] = 0u64
    return -1i64
  }
  if sx == gx && sy == gy {
    out_expanded[0] = 0u64
    return 0i64
  }
  let open_s: u32 = cur_stamp << 1u32
  let closed_s: u32 = open_s | 1u32
  let s_idx: usize = (sy as usize) * w + (sx as usize)
  let g_idx: usize = (gy as usize) * w + (gx as usize)
  g_score[s_idx] = 0u32
  stamp[s_idx] = open_s
  parent[s_idx] = -1i32
  pdir_arr[s_idx] = 8u8
  let h0: u64 = octile_h(sx, sy, gx, gy) as u64
  heap[0] = (h0 << 32u64) | (s_idx as u64)
  let mut hsz: usize = 1usize
  hlen[0] = 1usize

  let mut expanded: u64 = 0u64
  let is_pow2: bool = w > 0usize && (w & (w - 1usize)) == 0usize
  let w_mask: usize = if is_pow2 { w - 1usize } else { 0usize }
  let mut w_shift: usize = 0usize
  if is_pow2 {
    let mut tmp: usize = w
    while tmp > 1usize {
      tmp = tmp >> 1usize
      w_shift = w_shift + 1usize
    }
  }

  while hsz > 0usize {
    let entry: u64 = heap[0]
    hsz = hsz - 1usize
    if hsz > 0usize {
      let last: u64 = heap[hsz]
      let mut pi: usize = 0usize
      let half: usize = hsz >> 1usize
      while pi < half {
        let mut ci: usize = (pi << 1usize) + 1usize
        let rc: usize = ci + 1usize
        if rc < hsz && heap[rc] < heap[ci] {
          ci = rc
        }
        if heap[ci] < last {
          heap[pi] = heap[ci]
          pi = ci
        } else {
          break
        }
      }
      heap[pi] = last
    }

    let u: usize = (entry & 4294967295u64) as usize
    if stamp[u] == closed_s { continue }
    stamp[u] = closed_s
    if u == g_idx {
      hlen[0] = hsz
      out_expanded[0] = expanded
      return g_score[u] as i64
    }
    expanded = expanded + 1u64
    let ux: i32 = if is_pow2 { (u & w_mask) as i32 } else { (u % w) as i32 }
    let uy: i32 = if is_pow2 { (u >> w_shift) as i32 } else { (u / w) as i32 }
    let gu: u32 = g_score[u]
    let pd: usize = pdir_arr[u] as usize
    let u_jbase: usize = u * 8usize

    let mut d_mask: u32 = 0u32
    if pd == 8usize {
      d_mask = 255u32
    } else if pd == 2usize {
      d_mask = 4u32
      if !cell_walkable(grid, w, h, ux - 1i32, uy - 1i32) { d_mask = d_mask | 3u32 }
      if !cell_walkable(grid, w, h, ux - 1i32, uy + 1i32) { d_mask = d_mask | 24u32 }
    } else if pd == 6usize {
      d_mask = 64u32
      if !cell_walkable(grid, w, h, ux + 1i32, uy - 1i32) { d_mask = d_mask | 129u32 }
      if !cell_walkable(grid, w, h, ux + 1i32, uy + 1i32) { d_mask = d_mask | 48u32 }
    } else if pd == 4usize {
      d_mask = 16u32
      if !cell_walkable(grid, w, h, ux - 1i32, uy - 1i32) { d_mask = d_mask | 96u32 }
      if !cell_walkable(grid, w, h, ux + 1i32, uy - 1i32) { d_mask = d_mask | 12u32 }
    } else if pd == 0usize {
      d_mask = 1u32
      if !cell_walkable(grid, w, h, ux - 1i32, uy + 1i32) { d_mask = d_mask | 192u32 }
      if !cell_walkable(grid, w, h, ux + 1i32, uy + 1i32) { d_mask = d_mask | 6u32 }
    } else if pd == 1usize {
      d_mask = 7u32
    } else if pd == 3usize {
      d_mask = 28u32
    } else if pd == 5usize {
      d_mask = 112u32
    } else {
      d_mask = 193u32
    }

    for d in 0usize..8usize {
      if (d_mask & (1u32 << (d as u32))) == 0u32 { continue }
      let dist_i: i32 = jump[u_jbase + d] as i32
      let max_open: i32 = if dist_i > 0i32 { dist_i } else { 0i32 - dist_i }
      if max_open == 0i32 { continue }
      let dx: i32 = if d == 1usize || d == 2usize || d == 3usize { 1i32 } else if d == 5usize || d == 6usize || d == 7usize { -1i32 } else { 0i32 }
      let dy: i32 = if d == 0usize || d == 1usize || d == 7usize { -1i32 } else if d == 3usize || d == 4usize || d == 5usize { 1i32 } else { 0i32 }
      let mut step: i32 = 0i32
      let is_diag: bool = (d & 1usize) != 0usize

      if !is_diag {
        let mut hit_goal: bool = false
        if dx != 0i32 && uy == gy {
          let gdist: i32 = (gx - ux) * dx
          if gdist > 0i32 && gdist <= max_open {
            step = gdist
            hit_goal = true
          }
        } else if dy != 0i32 && ux == gx {
          let gdist: i32 = (gy - uy) * dy
          if gdist > 0i32 && gdist <= max_open {
            step = gdist
            hit_goal = true
          }
        }
        if !hit_goal {
          if dist_i > 0i32 { step = dist_i } else { continue }
        }
      } else {
        let ddx: i32 = (gx - ux) * dx
        let ddy: i32 = (gy - uy) * dy
        let mut hit_align: bool = false
        if ddx > 0i32 && ddy > 0i32 {
          let align_d: i32 = if ddx < ddy { ddx } else { ddy }
          if align_d <= max_open && (dist_i <= 0i32 || align_d < dist_i) {
            step = align_d
            hit_align = true
          }
        }
        if !hit_align {
          if dist_i > 0i32 { step = dist_i } else { continue }
        }
      }

      let nx: i32 = ux + dx * step
      let ny: i32 = uy + dy * step
      let v: usize = (ny as usize) * w + (nx as usize)
      let sv: u32 = stamp[v]
      if sv == closed_s { continue }
      let scost: u32 = if is_diag { 14u32 } else { 10u32 }
      let ng: u32 = gu + ((step as u32) * scost)
      if sv != open_s || ng < g_score[v] {
        g_score[v] = ng
        stamp[v] = open_s
        parent[v] = u as i32
        pdir_arr[v] = d as u8
        let adx: i32 = if nx >= gx { nx - gx } else { gx - nx }
        let ady: i32 = if ny >= gy { ny - gy } else { gy - ny }
        let mn: i32 = if adx < ady { adx } else { ady }
        let mx: i32 = if adx > ady { adx } else { ady }
        let h_val: u32 = ((mn as u32) * 14u32) + (((mx - mn) as u32) * 10u32)
        let f: u64 = (ng + h_val) as u64
        let val: u64 = (f << 32u64) | (v as u64)
        let mut qi: usize = hsz
        hsz = hsz + 1usize
        while qi > 0usize {
          let prnt: usize = (qi - 1usize) >> 1usize
          let pv: u64 = heap[prnt]
          if val < pv {
            heap[qi] = pv
            qi = prnt
          } else {
            break
          }
        }
        heap[qi] = val
      }
    }
  }
  hlen[0] = 0usize
  out_expanded[0] = expanded
  return -1i64
}

// ============================================================================
// Algorithm 3: Multi-Goal Dijkstra Flow-Field (O(V) Dial's Bucket Queue)
// ============================================================================
// Max edge weight is 14 -> circular 16-bucket queue (slot = dist & 15) with
// intrusive singly-linked lists per bucket (head[16], next[N]) -> O(V) time,
// zero dynamic reallocations, exact 10/14 octile shortest-path distances.

fn compute_flow_dir_row(grid: &[u8], dist: &[u32], w: usize, h: usize, y: usize, flow_dir: &mut [u8]) -> () {
  let inf: u32 = 4294967295u32
  let yi: i32 = y as i32
  let wi: i32 = w as i32
  let hi: i32 = h as i32
  for x in 0usize..w {
    let idx: usize = y * w + x
    let du: u32 = dist[idx]
    if grid[idx] != 0u8 || du == inf || du == 0u32 {
      flow_dir[idx] = 255u8
      continue
    }
    let xi: i32 = x as i32
    let open_n: bool = yi > 0i32 && grid[idx - w] == 0u8
    let open_s: bool = yi + 1i32 < hi && grid[idx + w] == 0u8
    let open_w: bool = xi > 0i32 && grid[idx - 1usize] == 0u8
    let open_e: bool = xi + 1i32 < wi && grid[idx + 1usize] == 0u8

    let mut best_cost: u32 = inf
    let mut best_d: u8 = 255u8

    if open_n {
      let c: u32 = dist[idx - w]
      if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 0u8 }
    }
    if open_n && open_e && grid[idx - w + 1usize] == 0u8 {
      let c: u32 = dist[idx - w + 1usize]
      if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 1u8 }
    }
    if open_e {
      let c: u32 = dist[idx + 1usize]
      if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 2u8 }
    }
    if open_s && open_e && grid[idx + w + 1usize] == 0u8 {
      let c: u32 = dist[idx + w + 1usize]
      if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 3u8 }
    }
    if open_s {
      let c: u32 = dist[idx + w]
      if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 4u8 }
    }
    if open_s && open_w && grid[idx + w - 1usize] == 0u8 {
      let c: u32 = dist[idx + w - 1usize]
      if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 5u8 }
    }
    if open_w {
      let c: u32 = dist[idx - 1usize]
      if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 6u8 }
    }
    if open_n && open_w && grid[idx - w - 1usize] == 0u8 {
      let c: u32 = dist[idx - w - 1usize]
      if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 7u8 }
    }
    flow_dir[idx] = best_d
  }
}

fn dijkstra_flow_field(
  grid: &[u8],
  w: usize,
  h: usize,
  goals: &[usize],
  n_goals: usize,
  dist: &mut [u32],
  flow_dir: &mut [u8],
  use_par: bool
) -> u64 {
  let total: usize = w * h
  let inf: u32 = 4294967295u32
  for i in 0usize..total { dist[i] = inf }

  region fr {
    let head: &mut [i32] = alloc<i32>(16usize) in fr
    let prev: &mut [i32] = alloc<i32>(total) in fr
    let next: &mut [i32] = alloc<i32>(total) in fr
    for b in 0usize..16usize { head[b] = -1i32 }

    let mut active: usize = 0usize
    for g in 0usize..n_goals {
      let gi: usize = goals[g]
      if gi < total && grid[gi] == 0u8 && dist[gi] != 0u32 {
        dist[gi] = 0u32
        let old_h: i32 = head[0]
        next[gi] = old_h
        prev[gi] = -1i32
        if old_h >= 0i32 { prev[old_h as usize] = gi as i32 }
        head[0] = gi as i32
        active = active + 1usize
      }
    }

    let mut cur_d: u32 = 0u32
    let mut visited: u64 = 0u64
    let wi: i32 = w as i32
    let hi: i32 = h as i32
    let is_pow2: bool = w > 0usize && (w & (w - 1usize)) == 0usize
    let w_mask: usize = if is_pow2 { w - 1usize } else { 0usize }
    let mut w_shift: usize = 0usize
    if is_pow2 {
      let mut tmp: usize = w
      while tmp > 1usize {
        tmp = tmp >> 1usize
        w_shift = w_shift + 1usize
      }
    }

    while active > 0usize {
      let mut slot: usize = (cur_d & 15u32) as usize
      while head[slot] < 0i32 {
        cur_d = cur_d + 1u32
        slot = (cur_d & 15u32) as usize
      }
      let u: usize = head[slot] as usize
      let nxt: i32 = next[u]
      head[slot] = nxt
      if nxt >= 0i32 { prev[nxt as usize] = -1i32 }
      active = active - 1usize
      visited = visited + 1u64

      let du: u32 = cur_d
      let ux: i32 = if is_pow2 { (u & w_mask) as i32 } else { (u % w) as i32 }
      let uy: i32 = if is_pow2 { (u >> w_shift) as i32 } else { (u / w) as i32 }
      let open_n: bool = uy > 0i32 && grid[u - w] == 0u8
      let open_s: bool = uy + 1i32 < hi && grid[u + w] == 0u8
      let open_w: bool = ux > 0i32 && grid[u - 1usize] == 0u8
      let open_e: bool = ux + 1i32 < wi && grid[u + 1usize] == 0u8

      let nd10: u32 = du + 10u32
      let nd14: u32 = du + 14u32

      // Inline bucket-relax helper pattern for 4 cardinals + 4 diagonals
      if open_n {
        let v: usize = u - w
        let od: u32 = dist[v]
        if nd10 < od {
          if od != inf {
            let ob: usize = (od & 15u32) as usize
            let pv: i32 = prev[v]
            let nv: i32 = next[v]
            if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
            if nv >= 0i32 { prev[nv as usize] = pv }
          } else {
            active = active + 1usize
          }
          dist[v] = nd10
          let nb: usize = (nd10 & 15u32) as usize
          let oh: i32 = head[nb]
          next[v] = oh
          prev[v] = -1i32
          if oh >= 0i32 { prev[oh as usize] = v as i32 }
          head[nb] = v as i32
        }
      }
      if open_s {
        let v: usize = u + w
        let od: u32 = dist[v]
        if nd10 < od {
          if od != inf {
            let ob: usize = (od & 15u32) as usize
            let pv: i32 = prev[v]
            let nv: i32 = next[v]
            if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
            if nv >= 0i32 { prev[nv as usize] = pv }
          } else {
            active = active + 1usize
          }
          dist[v] = nd10
          let nb: usize = (nd10 & 15u32) as usize
          let oh: i32 = head[nb]
          next[v] = oh
          prev[v] = -1i32
          if oh >= 0i32 { prev[oh as usize] = v as i32 }
          head[nb] = v as i32
        }
      }
      if open_w {
        let v: usize = u - 1usize
        let od: u32 = dist[v]
        if nd10 < od {
          if od != inf {
            let ob: usize = (od & 15u32) as usize
            let pv: i32 = prev[v]
            let nv: i32 = next[v]
            if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
            if nv >= 0i32 { prev[nv as usize] = pv }
          } else {
            active = active + 1usize
          }
          dist[v] = nd10
          let nb: usize = (nd10 & 15u32) as usize
          let oh: i32 = head[nb]
          next[v] = oh
          prev[v] = -1i32
          if oh >= 0i32 { prev[oh as usize] = v as i32 }
          head[nb] = v as i32
        }
      }
      if open_e {
        let v: usize = u + 1usize
        let od: u32 = dist[v]
        if nd10 < od {
          if od != inf {
            let ob: usize = (od & 15u32) as usize
            let pv: i32 = prev[v]
            let nv: i32 = next[v]
            if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
            if nv >= 0i32 { prev[nv as usize] = pv }
          } else {
            active = active + 1usize
          }
          dist[v] = nd10
          let nb: usize = (nd10 & 15u32) as usize
          let oh: i32 = head[nb]
          next[v] = oh
          prev[v] = -1i32
          if oh >= 0i32 { prev[oh as usize] = v as i32 }
          head[nb] = v as i32
        }
      }
      if open_n && open_e {
        let v: usize = u - w + 1usize
        if grid[v] == 0u8 {
          let od: u32 = dist[v]
          if nd14 < od {
            if od != inf {
              let ob: usize = (od & 15u32) as usize
              let pv: i32 = prev[v]
              let nv: i32 = next[v]
              if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
              if nv >= 0i32 { prev[nv as usize] = pv }
            } else {
              active = active + 1usize
            }
            dist[v] = nd14
            let nb: usize = (nd14 & 15u32) as usize
            let oh: i32 = head[nb]
            next[v] = oh
            prev[v] = -1i32
            if oh >= 0i32 { prev[oh as usize] = v as i32 }
            head[nb] = v as i32
          }
        }
      }
      if open_s && open_e {
        let v: usize = u + w + 1usize
        if grid[v] == 0u8 {
          let od: u32 = dist[v]
          if nd14 < od {
            if od != inf {
              let ob: usize = (od & 15u32) as usize
              let pv: i32 = prev[v]
              let nv: i32 = next[v]
              if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
              if nv >= 0i32 { prev[nv as usize] = pv }
            } else {
              active = active + 1usize
            }
            dist[v] = nd14
            let nb: usize = (nd14 & 15u32) as usize
            let oh: i32 = head[nb]
            next[v] = oh
            prev[v] = -1i32
            if oh >= 0i32 { prev[oh as usize] = v as i32 }
            head[nb] = v as i32
          }
        }
      }
      if open_s && open_w {
        let v: usize = u + w - 1usize
        if grid[v] == 0u8 {
          let od: u32 = dist[v]
          if nd14 < od {
            if od != inf {
              let ob: usize = (od & 15u32) as usize
              let pv: i32 = prev[v]
              let nv: i32 = next[v]
              if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
              if nv >= 0i32 { prev[nv as usize] = pv }
            } else {
              active = active + 1usize
            }
            dist[v] = nd14
            let nb: usize = (nd14 & 15u32) as usize
            let oh: i32 = head[nb]
            next[v] = oh
            prev[v] = -1i32
            if oh >= 0i32 { prev[oh as usize] = v as i32 }
            head[nb] = v as i32
          }
        }
      }
      if open_n && open_w {
        let v: usize = u - w - 1usize
        if grid[v] == 0u8 {
          let od: u32 = dist[v]
          if nd14 < od {
            if od != inf {
              let ob: usize = (od & 15u32) as usize
              let pv: i32 = prev[v]
              let nv: i32 = next[v]
              if pv >= 0i32 { next[pv as usize] = nv } else { head[ob] = nv }
              if nv >= 0i32 { prev[nv as usize] = pv }
            } else {
              active = active + 1usize
            }
            dist[v] = nd14
            let nb: usize = (nd14 & 15u32) as usize
            let oh: i32 = head[nb]
            next[v] = oh
            prev[v] = -1i32
            if oh >= 0i32 { prev[oh as usize] = v as i32 }
            head[nb] = v as i32
          }
        }
      }
    }

    if use_par && h >= 64usize {
      par for y in 0usize..h {
        let row_base: usize = y * w
        let yi: i32 = y as i32
        for x in 0usize..w {
          let idx: usize = row_base + x
          let du: u32 = dist[idx]
          if grid[idx] != 0u8 || du == inf || du == 0u32 {
            flow_dir[row_base + x] = 255u8
          } else {
            let xi: i32 = x as i32
            let open_n: bool = yi > 0i32 && grid[idx - w] == 0u8
            let open_s: bool = yi + 1i32 < hi && grid[idx + w] == 0u8
            let open_w: bool = xi > 0i32 && grid[idx - 1usize] == 0u8
            let open_e: bool = xi + 1i32 < wi && grid[idx + 1usize] == 0u8
            let mut best_cost: u32 = inf
            let mut best_d: u8 = 255u8
            if open_n { let c: u32 = dist[idx - w]; if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 0u8 } }
            if open_n && open_e && grid[idx - w + 1usize] == 0u8 { let c: u32 = dist[idx - w + 1usize]; if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 1u8 } }
            if open_e { let c: u32 = dist[idx + 1usize]; if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 2u8 } }
            if open_s && open_e && grid[idx + w + 1usize] == 0u8 { let c: u32 = dist[idx + w + 1usize]; if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 3u8 } }
            if open_s { let c: u32 = dist[idx + w]; if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 4u8 } }
            if open_s && open_w && grid[idx + w - 1usize] == 0u8 { let c: u32 = dist[idx + w - 1usize]; if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 5u8 } }
            if open_w { let c: u32 = dist[idx - 1usize]; if c != inf && c + 10u32 < best_cost { best_cost = c + 10u32; best_d = 6u8 } }
            if open_n && open_w && grid[idx - w - 1usize] == 0u8 { let c: u32 = dist[idx - w - 1usize]; if c != inf && c + 14u32 < best_cost { best_cost = c + 14u32; best_d = 7u8 } }
            flow_dir[row_base + x] = best_d
          }
        }
      }
    } else {
      for y in 0usize..h {
        compute_flow_dir_row(grid, dist, w, h, y, flow_dir)
      }
    }
    return visited
  }
}

// ============================================================================
// Algorithm 4: Deterministic Multi-Agent Collision-Free Crowd Routing
// ============================================================================

fn simulate_crowd(
  grid: &[u8],
  dist: &[u32],
  flow_dir: &[u8],
  w: usize,
  h: usize,
  ax: &mut [i32],
  ay: &mut [i32],
  n_agents: usize,
  max_ticks: usize,
  out_stats: &mut [u64]
) -> () {
  // out_stats: [0]=arrived, [1]=total_moves, [2]=overlaps, [3]=wall_hits, [4]=ticks_run
  let total: usize = w * h
  let inf: u32 = 4294967295u32
  region cr {
    let occ: &mut [i32] = alloc<i32>(total) in cr
    let active_a: &mut [u8] = alloc<u8>(n_agents) in cr
    let order: &mut [usize] = alloc<usize>(n_agents) in cr
    for i in 0usize..total { occ[i] = -1i32 }
    let mut arrived: u64 = 0u64
    let mut total_moves: u64 = 0u64
    let mut overlaps: u64 = 0u64
    let mut wall_hits: u64 = 0u64

    for a in 0usize..n_agents {
      let idx: usize = (ay[a] as usize) * w + (ax[a] as usize)
      if grid[idx] != 0u8 { wall_hits = wall_hits + 1u64 }
      if dist[idx] == 0u32 {
        active_a[a] = 0u8
        arrived = arrived + 1u64
      } else {
        if occ[idx] != -1i32 { overlaps = overlaps + 1u64 }
        occ[idx] = a as i32
        active_a[a] = 1u8
      }
      order[a] = a
    }

    let mut ticks_run: u64 = 0u64
    for _t in 0usize..max_ticks {
      if arrived == (n_agents as u64) { break }
      ticks_run = ticks_run + 1u64
      // Insertion-sort active agent order by (dist[cell], agent_id) so front agents clear bottlenecks first
      for i in 1usize..n_agents {
        let key: usize = order[i]
        let kd: u32 = dist[(ay[key] as usize) * w + (ax[key] as usize)]
        let mut j: usize = i
        while j > 0usize {
          let pj: usize = order[j - 1usize]
          let pd: u32 = dist[(ay[pj] as usize) * w + (ax[pj] as usize)]
          if pd > kd || (pd == kd && pj > key) {
            order[j] = pj
            j = j - 1usize
          } else {
            break
          }
        }
        order[j] = key
      }

      let mut moved_any: bool = false
      for oi in 0usize..n_agents {
        let a: usize = order[oi]
        if active_a[a] == 0u8 { continue }
        let x: i32 = ax[a]
        let y: i32 = ay[a]
        let u: usize = (y as usize) * w + (x as usize)
        let du: u32 = dist[u]
        if du == 0u32 {
          occ[u] = -1i32
          active_a[a] = 0u8
          arrived = arrived + 1u64
          continue
        }
        let fd: u8 = flow_dir[u]
        if fd >= 8u8 { continue }
        let base_d: usize = fd as usize
        // Try preferred direction, then +/-1, +/-2 offsets
        let mut chosen: i32 = -1i32
        for k in 0usize..5usize {
          let cand_d: usize = if k == 0usize { base_d }
            else if k == 1usize { (base_d + 1usize) & 7usize }
            else if k == 2usize { (base_d + 7usize) & 7usize }
            else if k == 3usize { (base_d + 2usize) & 7usize }
            else { (base_d + 6usize) & 7usize }
          if can_step(grid, w, h, x, y, cand_d) {
            let nx: i32 = x + dir_dx(cand_d)
            let ny: i32 = y + dir_dy(cand_d)
            let v: usize = (ny as usize) * w + (nx as usize)
            if occ[v] == -1i32 && dist[v] != inf && dist[v] <= du {
              chosen = cand_d as i32
              break
            }
          }
        }
        if chosen >= 0i32 {
          let cd: usize = chosen as usize
          let nx: i32 = x + dir_dx(cd)
          let ny: i32 = y + dir_dy(cd)
          let v: usize = (ny as usize) * w + (nx as usize)
          occ[u] = -1i32
          ax[a] = nx
          ay[a] = ny
          total_moves = total_moves + 1u64
          moved_any = true
          if dist[v] == 0u32 {
            active_a[a] = 0u8
            arrived = arrived + 1u64
          } else {
            if occ[v] != -1i32 { overlaps = overlaps + 1u64 }
            occ[v] = a as i32
          }
        }
      }
      // Verify 0-overlap invariant on occupancy grid
      for a in 0usize..n_agents {
        if active_a[a] != 0u8 {
          let idx: usize = (ay[a] as usize) * w + (ax[a] as usize)
          if grid[idx] != 0u8 { wall_hits = wall_hits + 1u64 }
          if occ[idx] != (a as i32) { overlaps = overlaps + 1u64 }
        }
      }
      if !moved_any { break }
    }
    out_stats[0] = arrived
    out_stats[1] = total_moves
    out_stats[2] = overlaps
    out_stats[3] = wall_hits
    out_stats[4] = ticks_run
  }
}

// ============================================================================
// Pure-Phase 1600x900 RGB8 PNG Encoder (RFC 1950 Stored Blocks + CRC32 + Adler32)
// ============================================================================

fn crc32_init_256(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], off: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in off..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  return c ^ 4294967295u32
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn write_png_rgb8(path_z: &[u8], img: &[u8], w: usize, h: usize) -> bool {
  let row_bytes: usize = 1usize + w * 3usize
  let raw_len: usize = h * row_bytes
  let n_blocks: usize = (raw_len + 65534usize) / 65535usize
  let max_png: usize = 64usize + 2usize + raw_len + n_blocks * 5usize + 32usize

  region pr {
    let crc_tbl: &mut [u32] = alloc<u32>(256usize) in pr
    crc32_init_256(crc_tbl)
    let raw: &mut [u8] = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let rbase: usize = y * row_bytes
      raw[rbase] = 0u8
      let sbase: usize = y * w * 3usize
      for k in 0usize..(w * 3usize) {
        raw[rbase + 1usize + k] = img[sbase + k]
      }
    }
    // Adler-32
    let mut s1: u32 = 1u32
    let mut s2: u32 = 0u32
    let mut i: usize = 0usize
    while i < raw_len {
      let mut blk_end: usize = i + 5552usize
      if blk_end > raw_len { blk_end = raw_len }
      for k in i..blk_end {
        s1 = s1 + (raw[k] as u32)
        s2 = s2 + s1
      }
      s1 = s1 % 65521u32
      s2 = s2 % 65521u32
      i = blk_end
    }
    let adler: u32 = (s2 << 16u32) | s1

    let out: &mut [u8] = alloc<u8>(max_png) in pr
    out[0] = 137u8; out[1] = 80u8; out[2] = 78u8; out[3] = 71u8
    out[4] = 13u8; out[5] = 10u8; out[6] = 26u8; out[7] = 10u8
    let mut p: usize = 8usize

    // IHDR
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 2u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_s, p)
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    // IDAT
    let idat_len_p: usize = p
    p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut rem: usize = raw_len
    let mut roff: usize = 0usize
    while rem > 0usize {
      let chunk: usize = if rem > 65535usize { 65535usize } else { rem }
      let is_last: u8 = if chunk == rem { 1u8 } else { 0u8 }
      out[p] = is_last; p = p + 1usize
      let l16: u32 = chunk as u32
      let nl16: u32 = l16 ^ 65535u32
      out[p] = (l16 & 255u32) as u8; out[p + 1usize] = ((l16 >> 8u32) & 255u32) as u8; p = p + 2usize
      out[p] = (nl16 & 255u32) as u8; out[p + 1usize] = ((nl16 >> 8u32) & 255u32) as u8; p = p + 2usize
      for k in 0usize..chunk {
        out[p + k] = raw[roff + k]
      }
      p = p + chunk
      roff = roff + chunk
      rem = rem - chunk
    }
    write_be_u32(out, p, adler); p = p + 4usize
    let idat_len: u32 = (p - zlib_s) as u32
    write_be_u32(out, idat_len_p, idat_len)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_crc_s, p)
    write_be_u32(out, p, idat_crc); p = p + 4usize

    // IEND
    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_s, p)
    write_be_u32(out, p, iend_crc); p = p + 4usize

    let plen: usize = path_cstr_len(path_z)
    if plen == 0usize || plen >= 4096usize || p > out.len() {
      print_str_fd(2i32, "phase_nav error: invalid PNG output path or length\n")
      return false
    }
    return write_bytes(bytes_to_str(path_z, plen), &out[0usize..p]) == (p as i64)
  }
}

// ============================================================================
// Phase Quantum 1600x900 Maze + Flow-Field + Optimal JPS+ Path Renderer
// Palette: #070913, #2563eb, #38bdf8, #7c3aed, #a855f7, #22d3ee
// ============================================================================

fn blend_px(img: &mut [u8], iw: usize, ih: usize, x: i32, y: i32, r: i32, g: i32, b: i32, alpha: i32) -> () {
  if x < 0i32 || y < 0i32 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= iw || yu >= ih { return }
  let off: usize = (yu * iw + xu) * 3usize
  let inv: i32 = 255i32 - alpha
  let nr: i32 = ((img[off] as i32) * inv + r * alpha) / 255i32
  let ng: i32 = ((img[off + 1usize] as i32) * inv + g * alpha) / 255i32
  let nb: i32 = ((img[off + 2usize] as i32) * inv + b * alpha) / 255i32
  img[off] = (if nr > 255i32 { 255i32 } else { nr }) as u8
  img[off + 1usize] = (if ng > 255i32 { 255i32 } else { ng }) as u8
  img[off + 2usize] = (if nb > 255i32 { 255i32 } else { nb }) as u8
}

fn draw_disc(img: &mut [u8], iw: usize, ih: usize, cx: i32, cy: i32, rad: i32, r: i32, g: i32, b: i32, max_a: i32) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      let d2: i32 = dx * dx + dy * dy
      if d2 <= r2 {
        let a: i32 = if r2 > 0i32 { (max_a * (r2 - d2)) / r2 } else { max_a }
        blend_px(img, iw, ih, cx + dx, cy + dy, r, g, b, a)
      }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_line_glow(img: &mut [u8], iw: usize, ih: usize, x0: i32, y0: i32, x1: i32, y1: i32, rad: i32, r: i32, g: i32, b: i32, alpha: i32) -> () {
  let adx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let ady: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if adx > ady { adx } else { ady }
  if steps == 0i32 {
    draw_disc(img, iw, ih, x0, y0, rad, r, g, b, alpha)
    return
  }
  let mut s: i32 = 0i32
  while s <= steps {
    let px: i32 = x0 + ((x1 - x0) * s) / steps
    let py: i32 = y0 + ((y1 - y0) * s) / steps
    draw_disc(img, iw, ih, px, py, rad, r, g, b, alpha)
    s = s + 1i32
  }
}

fn render_quantum_png(path_z: &[u8], seed: u64, color: bool) -> i32 {
  let gw: usize = 160usize
  let gh: usize = 90usize
  let cell_px: usize = 10usize
  let iw: usize = gw * cell_px // 1600
  let ih: usize = gh * cell_px // 900
  let total: usize = gw * gh

  region rr {
    let grid: &mut [u8] = alloc<u8>(total) in rr
    gen_map_maze(grid, gw, gh, seed)
    // Ensure start near top-left and goal near bottom-right are open
    let mut sx: i32 = 3i32
    let mut sy: i32 = 3i32
    let mut gx: i32 = (gw - 4usize) as i32
    let mut gy: i32 = (gh - 4usize) as i32
    // Find nearest open cells
    for r in 0i32..16i32 {
      if cell_walkable(grid, gw, gh, sx + r, sy + r) { sx = sx + r; sy = sy + r; break }
    }
    for r in 0i32..16i32 {
      if cell_walkable(grid, gw, gh, gx - r, gy - r) { gx = gx - r; gy = gy - r; break }
    }

    // Compute flow-field from goal
    let dist: &mut [u32] = alloc<u32>(total) in rr
    let flow_dir: &mut [u8] = alloc<u8>(total) in rr
    let goals: &mut [usize] = alloc<usize>(1usize) in rr
    goals[0] = (gy as usize) * gw + (gx as usize)
    let _vis: u64 = dijkstra_flow_field(grid, gw, gh, goals, 1usize, dist, flow_dir, true)

    // Precompute JPS+ and run optimal search from start to goal
    let jump: &mut [i16] = alloc<i16>(total * 8usize) in rr
    jps_precompute(grid, gw, gh, jump, true)
    let g_score: &mut [u32] = alloc<u32>(total) in rr
    let stamp: &mut [u32] = alloc<u32>(total) in rr
    let parent: &mut [i32] = alloc<i32>(total) in rr
    let pdir_arr: &mut [u8] = alloc<u8>(total) in rr
    let heap: &mut [u64] = alloc<u64>(total * 4usize) in rr
    let hlen: &mut [usize] = alloc<usize>(1usize) in rr
    let exp: &mut [u64] = alloc<u64>(1usize) in rr
    for i in 0usize..total { stamp[i] = 0u32; parent[i] = -1i32 }
    let cost: i64 = jps_plus_search(
      grid, jump, gw, gh, sx, sy, gx, gy,
      g_score, stamp, parent, pdir_arr, heap, hlen, 1u32, exp
    )

    // Find max reachable distance for smooth Phase Quantum gradient
    let inf: u32 = 4294967295u32
    let mut max_d: u32 = 1u32
    for i in 0usize..total {
      if dist[i] != inf && dist[i] > max_d { max_d = dist[i] }
    }

    // Allocate 1600x900 RGB8 canvas filled with #070913 (7, 9, 19)
    let img: &mut [u8] = alloc<u8>(iw * ih * 3usize) in rr
    for p in 0usize..(iw * ih) {
      img[p * 3usize] = 7u8
      img[p * 3usize + 1usize] = 9u8
      img[p * 3usize + 2usize] = 19u8
    }

    // Paint flow-field heatmap + contour bands + architectural wall bevels
    for cy in 0usize..gh {
      for cx in 0usize..gw {
        let idx: usize = cy * gw + cx
        let bx: usize = cx * cell_px
        let by: usize = cy * cell_px
        if grid[idx] != 0u8 {
          // Wall cell: #070913 core + subtle #2563eb / #7c3aed border bevel next to open space
          let open_n: bool = cy > 0usize && grid[idx - gw] == 0u8
          let open_s: bool = cy + 1usize < gh && grid[idx + gw] == 0u8
          let open_w: bool = cx > 0usize && grid[idx - 1usize] == 0u8
          let open_e: bool = cx + 1usize < gw && grid[idx + 1usize] == 0u8
          for py in 0usize..cell_px {
            for px in 0usize..cell_px {
              let is_bevel: bool = (py == 0usize && open_n) || (py == cell_px - 1usize && open_s)
                || (px == 0usize && open_w) || (px == cell_px - 1usize && open_e)
              let off: usize = ((by + py) * iw + (bx + px)) * 3usize
              if is_bevel {
                img[off] = 56u8
                img[off + 1usize] = 92u8
                img[off + 2usize] = 186u8
              } else {
                img[off] = 7u8
                img[off + 1usize] = 9u8
                img[off + 2usize] = 19u8
              }
            }
          }
        } else {
          // Open cell shaded by Dijkstra flow-field distance
          // Gradient: near goal #22d3ee (34,211,238) -> #38bdf8 (56,189,248) -> #7c3aed (124,58,237) -> #2563eb (37,99,235) -> #070913
          let d: u32 = dist[idx]
          let mut cr: i32 = 12i32
          let mut cg: i32 = 16i32
          let mut cb: i32 = 34i32
          if d != inf {
            let t: i32 = ((d as u64) * 1000u64 / (max_d as u64)) as i32
            if t < 250i32 {
              // #22d3ee -> #38bdf8 -> #7c3aed (muted for clean readability)
              let u: i32 = t * 4i32
              cr = (34i32 * (1000i32 - u) + 56i32 * u) / 1000i32
              cg = (150i32 * (1000i32 - u) + 128i32 * u) / 1000i32
              cb = (180i32 * (1000i32 - u) + 195i32 * u) / 1000i32
            } else if t < 600i32 {
              let u: i32 = ((t - 250i32) * 1000i32) / 350i32
              cr = (56i32 * (1000i32 - u) + 92i32 * u) / 1000i32
              cg = (128i32 * (1000i32 - u) + 46i32 * u) / 1000i32
              cb = (195i32 * (1000i32 - u) + 178i32 * u) / 1000i32
            } else {
              let u: i32 = ((t - 600i32) * 1000i32) / 400i32
              cr = (92i32 * (1000i32 - u) + 26i32 * u) / 1000i32
              cg = (46i32 * (1000i32 - u) + 48i32 * u) / 1000i32
              cb = (178i32 * (1000i32 - u) + 118i32 * u) / 1000i32
            }
            // Subtle iso-distance contour pulse every 120 units (12 cells)
            let band: u32 = d % 120u32
            if band < 14u32 {
              cr = cr + 18i32
              cg = cg + 22i32
              cb = cb + 30i32
            }
          }
          if cr > 255i32 { cr = 255i32 }
          if cg > 255i32 { cg = 255i32 }
          if cb > 255i32 { cb = 255i32 }
          for py in 0usize..cell_px {
            for px in 0usize..cell_px {
              let off: usize = ((by + py) * iw + (bx + px)) * 3usize
              img[off] = cr as u8
              img[off + 1usize] = cg as u8
              img[off + 2usize] = cb as u8
            }
          }
          // Draw crisp flow-field direction micro-vector every 2x2 cells
          if (cx & 1usize) == 1usize && (cy & 1usize) == 1usize && flow_dir[idx] < 8u8 {
            let fd: usize = flow_dir[idx] as usize
            let mx: i32 = (bx + 5usize) as i32
            let my: i32 = (by + 5usize) as i32
            let tx: i32 = mx + dir_dx(fd) * 3i32
            let ty: i32 = my + dir_dy(fd) * 3i32
            draw_line_glow(img, iw, ih, mx, my, tx, ty, 1i32, 168i32, 85i32, 247i32, 145i32)
            blend_px(img, iw, ih, tx, ty, 56i32, 189i32, 248i32, 210i32)
          }
        }
      }
    }

    // Highlight JPS+ closed jump points explored during search in #a855f7
    for idx in 0usize..total {
      if stamp[idx] == 3u32 {
        let jx: i32 = ((idx % gw) * cell_px + 5usize) as i32
        let jy: i32 = ((idx / gw) * cell_px + 5usize) as i32
        draw_disc(img, iw, ih, jx, jy, 4i32, 168i32, 85i32, 247i32, 175i32)
      }
    }

    // Draw glowing optimal JPS+ path ribbon (#22d3ee neon cyan + #38bdf8 halo)
    if cost >= 0i64 {
      let mut cur: i32 = (gy as usize * gw + gx as usize) as i32
      while cur >= 0i32 {
        let p_node: i32 = parent[cur as usize]
        if p_node < 0i32 { break }
        let x0: i32 = (((cur as usize) % gw) * cell_px + 5usize) as i32
        let y0: i32 = (((cur as usize) / gw) * cell_px + 5usize) as i32
        let x1: i32 = (((p_node as usize) % gw) * cell_px + 5usize) as i32
        let y1: i32 = (((p_node as usize) / gw) * cell_px + 5usize) as i32
        draw_line_glow(img, iw, ih, x0, y0, x1, y1, 6i32, 56i32, 189i32, 248i32, 95i32)
        draw_line_glow(img, iw, ih, x0, y0, x1, y1, 3i32, 34i32, 211i32, 238i32, 245i32)
        // Jump-point node marker along optimal path
        draw_disc(img, iw, ih, x0, y0, 5i32, 168i32, 85i32, 247i32, 210i32)
        draw_disc(img, iw, ih, x0, y0, 2i32, 235i32, 250i32, 255i32, 255i32)
        cur = p_node
      }
    }

    // Start (#38bdf8) and Goal (#22d3ee) concentric beacons
    let spx: i32 = ((sx as usize) * cell_px + 5usize) as i32
    let spy: i32 = ((sy as usize) * cell_px + 5usize) as i32
    let gpx: i32 = ((gx as usize) * cell_px + 5usize) as i32
    let gpy: i32 = ((gy as usize) * cell_px + 5usize) as i32
    draw_disc(img, iw, ih, spx, spy, 14i32, 56i32, 189i32, 248i32, 140i32)
    draw_disc(img, iw, ih, spx, spy, 7i32, 34i32, 211i32, 238i32, 255i32)
    draw_disc(img, iw, ih, gpx, gpy, 16i32, 168i32, 85i32, 247i32, 160i32)
    draw_disc(img, iw, ih, gpx, gpy, 9i32, 34i32, 211i32, 238i32, 255i32)
    draw_disc(img, iw, ih, gpx, gpy, 4i32, 240i32, 253i32, 255i32, 255i32)

    let ok: bool = write_png_rgb8(path_z, img, iw, ih)
    if !ok {
      print_str_fd(2i32, "phase_nav error: failed to write PNG output\n")
      return 1i32
    }

    let out: &mut [u8] = alloc<u8>(1024usize) in rr
    let mut p: usize = emit_banner(out, 0usize, 1024usize, color, "Phase Quantum PNG Renderer", "1600x900 RGB8")
    p = b_str(out, p, 1024usize, "  grid=160x90 jps_cost=")
    p = b_i64(out, p, 1024usize, cost)
    p = b_str(out, p, 1024usize, " jps_expanded=")
    p = b_u64(out, p, 1024usize, exp[0])
    p = b_str(out, p, 1024usize, " max_flow_dist=")
    p = b_u64(out, p, 1024usize, max_d as u64)
    p = b_str(out, p, 1024usize, "\n")
    let _w: bool = write_all_fd(1i32, out, 0usize, p)
    return 0i32
  }
}

// ============================================================================
// Batch Benchmark Harness (1c vs 15c, Deterministic Queries + Flow-Fields)
// ============================================================================

fn pick_open_cells(grid: &[u8], w: usize, h: usize, seed: u64, count: usize, ox: &mut [i32], oy: &mut [i32]) -> usize {
  let mut st: u64 = splitmix64(seed ^ 9090909u64)
  let mut got: usize = 0usize
  let mut tries: usize = 0usize
  let max_tries: usize = count * 40usize + 1000usize
  while got < count && tries < max_tries {
    st = splitmix64(st)
    let x: usize = (st % (w as u64)) as usize
    st = splitmix64(st)
    let y: usize = (st % (h as u64)) as usize
    if grid[y * w + x] == 0u8 {
      ox[got] = x as i32
      oy[got] = y as i32
      got = got + 1usize
    }
    tries = tries + 1usize
  }
  return got
}

fn run_bench(mode: i32, n_queries: usize, map_sz: usize, flow_sz: usize, flow_cnt: usize, use_par: bool, seed: u64, color: bool) -> i32 {
  // mode: 0=all, 1=jps, 2=astar, 3=flow
  region br {
    let mut jps_sum: u64 = 0u64
    let mut jps_found: u64 = 0u64
    let mut jps_exp: u64 = 0u64
    let mut astar_sum: u64 = 0u64
    let mut astar_found: u64 = 0u64
    let mut astar_exp: u64 = 0u64
    let mut flow_hash: u64 = 0u64
    let mut flow_vis_sum: u64 = 0u64

    if mode == 0i32 || mode == 1i32 || mode == 2i32 {
      let total: usize = map_sz * map_sz
      let grid: &mut [u8] = alloc<u8>(total) in br
      gen_map_dungeon(grid, map_sz, map_sz, seed)
      let sx: &mut [i32] = alloc<i32>(n_queries) in br
      let sy: &mut [i32] = alloc<i32>(n_queries) in br
      let gx: &mut [i32] = alloc<i32>(n_queries) in br
      let gy: &mut [i32] = alloc<i32>(n_queries) in br
      let got_s: usize = pick_open_cells(grid, map_sz, map_sz, seed + 11u64, n_queries, sx, sy)
      let got_g: usize = pick_open_cells(grid, map_sz, map_sz, seed + 29u64, n_queries, gx, gy)
      let qn: usize = if got_s < got_g { got_s } else { got_g }

      if mode == 0i32 || mode == 1i32 {
        let jump: &mut [i16] = alloc<i16>(total * 8usize) in br
        jps_precompute(grid, map_sz, map_sz, jump, use_par)
        let n_workers: usize = if use_par { 15usize } else { 1usize }
        let w_sum: &mut [u64] = alloc<u64>(64usize) in br
        let w_found: &mut [u64] = alloc<u64>(64usize) in br
        let w_exp: &mut [u64] = alloc<u64>(64usize) in br
        for wi in 0usize..64usize { w_sum[wi] = 0u64; w_found[wi] = 0u64; w_exp[wi] = 0u64 }

        if use_par {
          #tile(15)
          par for wi in 0usize..15usize {
            let mut ls: u64 = 0u64
            let mut lf: u64 = 0u64
            let mut le: u64 = 0u64
            if wi < n_workers {
              let q0: usize = (wi * qn) / n_workers
              let q1: usize = ((wi + 1usize) * qn) / n_workers
              region wr {
                let g_score: &mut [u32] = alloc<u32>(total) in wr
                let stamp: &mut [u32] = alloc<u32>(total) in wr
                let parent: &mut [i32] = alloc<i32>(total) in wr
                let pdir_arr: &mut [u8] = alloc<u8>(total) in wr
                let heap: &mut [u64] = alloc<u64>(total * 2usize) in wr
                let hlen: &mut [usize] = alloc<usize>(1usize) in wr
                let exp_o: &mut [u64] = alloc<u64>(1usize) in wr
                for i in 0usize..total { stamp[i] = 0u32 }
                let mut stp: u32 = 1u32
                for q in q0..q1 {
                  let c: i64 = jps_plus_search(
                    grid, jump, map_sz, map_sz, sx[q], sy[q], gx[q], gy[q],
                    g_score, stamp, parent, pdir_arr, heap, hlen, stp, exp_o
                  )
                  stp = stp + 1u32
                  if c >= 0i64 {
                    ls = wrapping_add(ls, c as u64)
                    lf = lf + 1u64
                  }
                  le = le + exp_o[0]
                }
              }
            }
            w_sum[wi] = ls
            w_found[wi] = lf
            w_exp[wi] = le
          }
        } else {
          region wr {
            let g_score: &mut [u32] = alloc<u32>(total) in wr
            let stamp: &mut [u32] = alloc<u32>(total) in wr
            let parent: &mut [i32] = alloc<i32>(total) in wr
            let pdir_arr: &mut [u8] = alloc<u8>(total) in wr
            let heap: &mut [u64] = alloc<u64>(total * 2usize) in wr
            let hlen: &mut [usize] = alloc<usize>(1usize) in wr
            let exp_o: &mut [u64] = alloc<u64>(1usize) in wr
            for i in 0usize..total { stamp[i] = 0u32 }
            let mut ls: u64 = 0u64
            let mut lf: u64 = 0u64
            let mut le: u64 = 0u64
            let mut stp: u32 = 1u32
            for q in 0usize..qn {
              let c: i64 = jps_plus_search(
                grid, jump, map_sz, map_sz, sx[q], sy[q], gx[q], gy[q],
                g_score, stamp, parent, pdir_arr, heap, hlen, stp, exp_o
              )
              stp = stp + 1u32
              if c >= 0i64 {
                ls = wrapping_add(ls, c as u64)
                lf = lf + 1u64
              }
              le = le + exp_o[0]
            }
            w_sum[0] = ls
            w_found[0] = lf
            w_exp[0] = le
          }
        }
        for wi in 0usize..64usize {
          jps_sum = wrapping_add(jps_sum, w_sum[wi])
          jps_found = jps_found + w_found[wi]
          jps_exp = jps_exp + w_exp[wi]
        }
      }

      if mode == 2i32 {
        let n_workers: usize = if use_par { 15usize } else { 1usize }
        let w_sum: &mut [u64] = alloc<u64>(64usize) in br
        let w_found: &mut [u64] = alloc<u64>(64usize) in br
        let w_exp: &mut [u64] = alloc<u64>(64usize) in br
        for wi in 0usize..64usize { w_sum[wi] = 0u64; w_found[wi] = 0u64; w_exp[wi] = 0u64 }
        if use_par {
          #tile(15)
          par for wi in 0usize..15usize {
            let mut ls: u64 = 0u64
            let mut lf: u64 = 0u64
            let mut le: u64 = 0u64
            if wi < n_workers {
              let q0: usize = (wi * qn) / n_workers
              let q1: usize = ((wi + 1usize) * qn) / n_workers
              region wr {
                let g_score: &mut [u32] = alloc<u32>(total) in wr
                let stamp: &mut [u32] = alloc<u32>(total) in wr
                let closed: &mut [u32] = alloc<u32>(total) in wr
                let parent: &mut [i32] = alloc<i32>(total) in wr
                let heap: &mut [u64] = alloc<u64>(total * 4usize) in wr
                let hlen: &mut [usize] = alloc<usize>(1usize) in wr
                let exp_o: &mut [u64] = alloc<u64>(1usize) in wr
                for i in 0usize..total { stamp[i] = 0u32; closed[i] = 0u32 }
                let mut stp: u32 = 1u32
                for q in q0..q1 {
                  let c: i64 = astar_search(
                    grid, map_sz, map_sz, sx[q], sy[q], gx[q], gy[q],
                    g_score, stamp, closed, parent, heap, hlen, stp, exp_o
                  )
                  stp = stp + 1u32
                  if c >= 0i64 {
                    ls = wrapping_add(ls, c as u64)
                    lf = lf + 1u64
                  }
                  le = le + exp_o[0]
                }
              }
            }
            w_sum[wi] = ls
            w_found[wi] = lf
            w_exp[wi] = le
          }
        } else {
          region wr {
            let g_score: &mut [u32] = alloc<u32>(total) in wr
            let stamp: &mut [u32] = alloc<u32>(total) in wr
            let closed: &mut [u32] = alloc<u32>(total) in wr
            let parent: &mut [i32] = alloc<i32>(total) in wr
            let heap: &mut [u64] = alloc<u64>(total * 4usize) in wr
            let hlen: &mut [usize] = alloc<usize>(1usize) in wr
            let exp_o: &mut [u64] = alloc<u64>(1usize) in wr
            for i in 0usize..total { stamp[i] = 0u32; closed[i] = 0u32 }
            let mut ls: u64 = 0u64
            let mut lf: u64 = 0u64
            let mut le: u64 = 0u64
            let mut stp: u32 = 1u32
            for q in 0usize..qn {
              let c: i64 = astar_search(
                grid, map_sz, map_sz, sx[q], sy[q], gx[q], gy[q],
                g_score, stamp, closed, parent, heap, hlen, stp, exp_o
              )
              stp = stp + 1u32
              if c >= 0i64 {
                ls = wrapping_add(ls, c as u64)
                lf = lf + 1u64
              }
              le = le + exp_o[0]
            }
            w_sum[0] = ls
            w_found[0] = lf
            w_exp[0] = le
          }
        }
        for wi in 0usize..64usize {
          astar_sum = wrapping_add(astar_sum, w_sum[wi])
          astar_found = astar_found + w_found[wi]
          astar_exp = astar_exp + w_exp[wi]
        }
      }
    }

    if mode == 0i32 || mode == 3i32 {
      let ftotal: usize = flow_sz * flow_sz
      let fgrid: &mut [u8] = alloc<u8>(ftotal) in br
      gen_map_dungeon(fgrid, flow_sz, flow_sz, seed + 77u64)
      let fgx: &mut [i32] = alloc<i32>(flow_cnt * 2usize) in br
      let fgy: &mut [i32] = alloc<i32>(flow_cnt * 2usize) in br
      let _got_f: usize = pick_open_cells(fgrid, flow_sz, flow_sz, seed + 131u64, flow_cnt * 2usize, fgx, fgy)

      let f_slots: usize = flow_cnt
      let per_hash: &mut [u64] = alloc<u64>(f_slots) in br
      let per_vis: &mut [u64] = alloc<u64>(f_slots) in br
      for f in 0usize..f_slots { per_hash[f] = 0u64; per_vis[f] = 0u64 }

      if use_par && flow_cnt > 1usize {
        #tile(15)
        par for f in 0usize..f_slots {
          let mut hsum: u64 = 0u64
          let mut vis: u64 = 0u64
          region wr {
            let dist: &mut [u32] = alloc<u32>(ftotal) in wr
            let fdir: &mut [u8] = alloc<u8>(ftotal) in wr
            let goals: &mut [usize] = alloc<usize>(2usize) in wr
            goals[0] = (fgy[f * 2usize] as usize) * flow_sz + (fgx[f * 2usize] as usize)
            goals[1] = (fgy[f * 2usize + 1usize] as usize) * flow_sz + (fgx[f * 2usize + 1usize] as usize)
            vis = dijkstra_flow_field(fgrid, flow_sz, flow_sz, goals, 2usize, dist, fdir, false)
            let inf: u32 = 4294967295u32
            for i in 0usize..ftotal {
              if dist[i] != inf {
                hsum = wrapping_add(hsum, (dist[i] as u64) ^ ((fdir[i] as u64) << 24u64))
              }
            }
          }
          per_hash[f] = hsum
          per_vis[f] = vis
        }
      } else {
        region wr {
          let dist: &mut [u32] = alloc<u32>(ftotal) in wr
          let fdir: &mut [u8] = alloc<u8>(ftotal) in wr
          let goals: &mut [usize] = alloc<usize>(2usize) in wr
          for f in 0usize..flow_cnt {
            goals[0] = (fgy[f * 2usize] as usize) * flow_sz + (fgx[f * 2usize] as usize)
            goals[1] = (fgy[f * 2usize + 1usize] as usize) * flow_sz + (fgx[f * 2usize + 1usize] as usize)
            let vis: u64 = dijkstra_flow_field(fgrid, flow_sz, flow_sz, goals, 2usize, dist, fdir, use_par)
            let mut hsum: u64 = 0u64
            let inf: u32 = 4294967295u32
            for i in 0usize..ftotal {
              if dist[i] != inf {
                hsum = wrapping_add(hsum, (dist[i] as u64) ^ ((fdir[i] as u64) << 24u64))
              }
            }
            per_hash[f] = hsum
            per_vis[f] = vis
          }
        }
      }
      for f in 0usize..f_slots {
        flow_hash = wrapping_add(flow_hash, per_hash[f])
        flow_vis_sum = flow_vis_sum + per_vis[f]
      }
    }

    let out: &mut [u8] = alloc<u8>(1024usize) in br
    let tag: str = if use_par { "15c par" } else { "1c" }
    let mut p: usize = emit_banner(out, 0usize, 1024usize, color, "Benchmark Summary", tag)
    if mode == 0i32 || mode == 1i32 {
      p = b_str(out, p, 1024usize, "  jps+  found=")
      p = b_u64(out, p, 1024usize, jps_found)
      p = b_str(out, p, 1024usize, " cost_sum=")
      p = b_u64(out, p, 1024usize, jps_sum)
      p = b_str(out, p, 1024usize, " expanded=")
      p = b_u64(out, p, 1024usize, jps_exp)
      p = b_str(out, p, 1024usize, "\n")
    }
    if mode == 2i32 {
      p = b_str(out, p, 1024usize, "  astar found=")
      p = b_u64(out, p, 1024usize, astar_found)
      p = b_str(out, p, 1024usize, " cost_sum=")
      p = b_u64(out, p, 1024usize, astar_sum)
      p = b_str(out, p, 1024usize, " expanded=")
      p = b_u64(out, p, 1024usize, astar_exp)
      p = b_str(out, p, 1024usize, "\n")
    }
    if mode == 0i32 || mode == 3i32 {
      p = b_str(out, p, 1024usize, "  flow  fields=")
      p = b_u64(out, p, 1024usize, flow_cnt as u64)
      p = b_str(out, p, 1024usize, " visited=")
      p = b_u64(out, p, 1024usize, flow_vis_sum)
      p = b_str(out, p, 1024usize, " hash=0x")
      p = b_hex64(out, p, 1024usize, flow_hash)
      p = b_str(out, p, 1024usize, "\n")
    }
    let _w: bool = write_all_fd(1i32, out, 0usize, p)
    return 0i32
  }
}

// ============================================================================
// Built-in Exhaustive Parity & Edge-Case Self-Test
// ============================================================================

fn verify_map_parity(kind: i32, w: usize, h: usize, seed: u64, n_q: usize) -> i32 {
  let total: usize = w * h
  region vr {
    let grid: &mut [u8] = alloc<u8>(total) in vr
    generate_map(kind, w, h, seed, grid)
    let jump: &mut [i16] = alloc<i16>(total * 8usize) in vr
    jps_precompute(grid, w, h, jump, false)

    let g1: &mut [u32] = alloc<u32>(total) in vr
    let s1: &mut [u32] = alloc<u32>(total) in vr
    let s1j: &mut [u32] = alloc<u32>(total) in vr
    let c1: &mut [u32] = alloc<u32>(total) in vr
    let p1: &mut [i32] = alloc<i32>(total) in vr
    let pd1: &mut [u8] = alloc<u8>(total) in vr
    let h1: &mut [u64] = alloc<u64>(total * 4usize + 16usize) in vr
    let hl1: &mut [usize] = alloc<usize>(1usize) in vr
    let e1: &mut [u64] = alloc<u64>(1usize) in vr
    for i in 0usize..total { s1[i] = 0u32; s1j[i] = 0u32; c1[i] = 0u32 }

    let sx: &mut [i32] = alloc<i32>(n_q) in vr
    let sy: &mut [i32] = alloc<i32>(n_q) in vr
    let gx: &mut [i32] = alloc<i32>(n_q) in vr
    let gy: &mut [i32] = alloc<i32>(n_q) in vr
    let ns: usize = pick_open_cells(grid, w, h, seed + 1u64, n_q, sx, sy)
    let ng: usize = pick_open_cells(grid, w, h, seed + 2u64, n_q, gx, gy)
    let qn: usize = if ns < ng { ns } else { ng }
    let mut stp: u32 = 1u32
    let mut mismatches: i32 = 0i32
    for q in 0usize..qn {
      let ca: i64 = astar_search(grid, w, h, sx[q], sy[q], gx[q], gy[q], g1, s1, c1, p1, h1, hl1, stp, e1)
      stp = stp + 1u32
      let cj: i64 = jps_plus_search(grid, jump, w, h, sx[q], sy[q], gx[q], gy[q], g1, s1j, p1, pd1, h1, hl1, stp, e1)
      stp = stp + 1u32
      if ca != cj {
        mismatches = mismatches + 1i32
      }
    }
    // Also test start==goal on first open cell
    if qn > 0usize {
      let ca0: i64 = astar_search(grid, w, h, sx[0], sy[0], sx[0], sy[0], g1, s1, c1, p1, h1, hl1, stp, e1)
      stp = stp + 1u32
      let cj0: i64 = jps_plus_search(grid, jump, w, h, sx[0], sy[0], sx[0], sy[0], g1, s1j, p1, pd1, h1, hl1, stp, e1)
      if ca0 != 0i64 || cj0 != 0i64 { mismatches = mismatches + 1i32 }
    }
    return mismatches
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut fails: i32 = 0i32
  fails = fails + verify_map_parity(0i32, 128usize, 128usize, 42u64, 80usize) // dungeon
  fails = fails + verify_map_parity(1i32, 128usize, 128usize, 43u64, 80usize) // office
  fails = fails + verify_map_parity(2i32, 65usize, 65usize, 44u64, 80usize)   // maze
  fails = fails + verify_map_parity(3i32, 64usize, 64usize, 45u64, 40usize)   // open
  fails = fails + verify_map_parity(4i32, 65usize, 65usize, 46u64, 40usize)   // corridor
  fails = fails + verify_map_parity(5i32, 64usize, 64usize, 47u64, 40usize)   // unreachable
  fails = fails + verify_map_parity(6i32, 1usize, 1usize, 48u64, 4usize)      // 1x1

  // Crowd zero-overlap verification on 64x64 dungeon with 64 agents
  let mut crowd_overlaps: u64 = 0u64
  let mut crowd_arrived: u64 = 0u64
  region cr {
    let w: usize = 64usize
    let h: usize = 64usize
    let grid: &mut [u8] = alloc<u8>(w * h) in cr
    gen_map_dungeon(grid, w, h, 99u64)
    let dist: &mut [u32] = alloc<u32>(w * h) in cr
    let fdir: &mut [u8] = alloc<u8>(w * h) in cr
    let gx: &mut [i32] = alloc<i32>(1usize) in cr
    let gy: &mut [i32] = alloc<i32>(1usize) in cr
    let _g: usize = pick_open_cells(grid, w, h, 500u64, 1usize, gx, gy)
    let goals: &mut [usize] = alloc<usize>(1usize) in cr
    goals[0] = (gy[0] as usize) * w + (gx[0] as usize)
    let _v: u64 = dijkstra_flow_field(grid, w, h, goals, 1usize, dist, fdir, false)

    let n_ag: usize = 64usize
    let ax: &mut [i32] = alloc<i32>(n_ag) in cr
    let ay: &mut [i32] = alloc<i32>(n_ag) in cr
    let occ_init: &mut [u8] = alloc<u8>(w * h) in cr
    for i in 0usize..(w * h) { occ_init[i] = 0u8 }
    let mut placed: usize = 0usize
    let mut st: u64 = splitmix64(777u64)
    while placed < n_ag {
      st = splitmix64(st)
      let x: usize = (st % (w as u64)) as usize
      st = splitmix64(st)
      let y: usize = (st % (h as u64)) as usize
      let idx: usize = y * w + x
      if grid[idx] == 0u8 && occ_init[idx] == 0u8 && dist[idx] < 4294967295u32 && dist[idx] > 0u32 {
        occ_init[idx] = 1u8
        ax[placed] = x as i32
        ay[placed] = y as i32
        placed = placed + 1usize
      }
    }
    let stats: &mut [u64] = alloc<u64>(5usize) in cr
    simulate_crowd(grid, dist, fdir, w, h, ax, ay, n_ag, 1000usize, stats)
    crowd_arrived = stats[0]
    crowd_overlaps = stats[2] + stats[3]
    if crowd_overlaps > 0u64 || crowd_arrived != (n_ag as u64) {
      fails = fails + 1i32
    }
  }

  region or {
    let out: &mut [u8] = alloc<u8>(512usize) in or
    let tag: str = if fails == 0i32 { "PASS" } else { "FAIL" }
    let mut p: usize = emit_banner(out, 0usize, 512usize, color, "Self-Test Parity Suite", tag)
    p = b_str(out, p, 512usize, "  jps+_vs_astar_mismatches=")
    p = b_i64(out, p, 512usize, fails as i64)
    p = b_str(out, p, 512usize, " crowd_arrived=")
    p = b_u64(out, p, 512usize, crowd_arrived)
    p = b_str(out, p, 512usize, "/64 overlaps=")
    p = b_u64(out, p, 512usize, crowd_overlaps)
    p = b_str(out, p, 512usize, "\n")
    let _w: bool = write_all_fd(1i32, out, 0usize, p)
  }
  return if fails == 0i32 { 0i32 } else { 1i32 }
}

// ============================================================================
// Map Spec Parser ("gen:kind:w:h:seed" or ASCII map file path)
// ============================================================================

fn parse_gen_spec(spec: &[u8], slen: usize, out_params: &mut [i64]) -> bool {
  // out_params: [0]=kind, [1]=w, [2]=h, [3]=seed
  if !slice_starts_with(spec, slen, "gen:") { return false }
  let mut p0: usize = 4usize
  let mut p1: usize = p0
  while p1 < slen && spec[p1] != 58u8 { p1 = p1 + 1usize }
  if p1 >= slen { return false }
  let klen: usize = p1 - p0
  let mut kind: i64 = -1i64
  region kr {
    let kb: &mut [u8] = alloc<u8>(klen + 1usize) in kr
    for i in 0usize..klen { kb[i] = spec[p0 + i] }
    if slice_eq_str(kb, klen, "dungeon") { kind = 0i64 }
    else if slice_eq_str(kb, klen, "office") { kind = 1i64 }
    else if slice_eq_str(kb, klen, "maze") { kind = 2i64 }
    else if slice_eq_str(kb, klen, "open") { kind = 3i64 }
    else if slice_eq_str(kb, klen, "corridor") { kind = 4i64 }
    else if slice_eq_str(kb, klen, "unreachable") { kind = 5i64 }
    else if slice_eq_str(kb, klen, "1x1") { kind = 6i64 }
  }
  if kind < 0i64 { return false }

  p0 = p1 + 1usize
  p1 = p0
  while p1 < slen && spec[p1] != 58u8 { p1 = p1 + 1usize }
  if p1 >= slen { return false }
  let wv: i64 = parse_u64_strict(spec, p0, p1 - p0)

  p0 = p1 + 1usize
  p1 = p0
  while p1 < slen && spec[p1] != 58u8 { p1 = p1 + 1usize }
  if p1 >= slen { return false }
  let hv: i64 = parse_u64_strict(spec, p0, p1 - p0)

  p0 = p1 + 1usize
  let sv: i64 = parse_u64_strict(spec, p0, slen - p0)
  if wv <= 0i64 || hv <= 0i64 || wv > 4096i64 || hv > 4096i64 || sv < 0i64 { return false }
  out_params[0] = kind
  out_params[1] = wv
  out_params[2] = hv
  out_params[3] = sv
  return true
}

// ============================================================================
// CLI Entrypoint & Usage
// ============================================================================

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase 2D Pathfinding Engine", "Zero Unsafe")
    p = b_str(b, p, 2048usize, "Usage:\n")
    p = b_str(b, p, 2048usize, "  phase_nav query <map_spec> <sx> <sy> <gx> <gy> [--algo jps+|astar|both] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_nav flow  <map_spec> <gx> <gy> [--jobs 1|par] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_nav crowd <map_spec> <n_agents> <gx> <gy> [--ticks N] [--seed N] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_nav bench [--mode jps|astar|flow|all] [--queries 2000] [--size 512] [--flow-size 1024] [--flow-count 15] [--jobs 1|par] [--seed 42] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_nav render <out.png> [--seed 42] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_nav selftest [--no-color]\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let pos0: &mut [u8] = alloc<u8>(4096usize) in app
    let mut pos0_len: usize = 0usize
    let pos_i: &mut [i64] = alloc<i64>(8usize) in app
    let mut n_pos: usize = 0usize

    let mut cmd: i32 = 0i32 // 1=query, 2=flow, 3=crowd, 4=bench, 5=render, 6=selftest, 7=help
    let mut no_color: bool = has_no_color_env()
    let mut use_par: bool = true
    let mut algo: i32 = 2i32 // 0=jps+, 1=astar, 2=both
    let mut bench_mode: i32 = 0i32 // 0=all, 1=jps, 2=astar, 3=flow
    let mut n_queries: usize = 2000usize
    let mut map_sz: usize = 512usize
    let mut flow_sz: usize = 1024usize
    let mut flow_cnt: usize = 15usize
    let mut max_ticks: usize = 2000usize
    let mut seed: u64 = 42u64

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      let alen: usize = if alen_i > 0i64 { alen_i as usize } else { 0usize }
      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 7i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_nav error: --jobs requires 1 or par\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") { use_par = false }
        else if slice_eq_str(arg_buf, vl, "par") { use_par = true }
        else {
          print_str_fd(2i32, "phase_nav error: invalid --jobs (expected 1 or par)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--algo") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_nav error: --algo requires jps+, astar, or both\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "jps+") { algo = 0i32 }
        else if slice_eq_str(arg_buf, vl, "astar") { algo = 1i32 }
        else if slice_eq_str(arg_buf, vl, "both") { algo = 2i32 }
        else {
          print_str_fd(2i32, "phase_nav error: invalid --algo\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--mode") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_nav error: --mode requires jps, astar, flow, or all\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "all") { bench_mode = 0i32 }
        else if slice_eq_str(arg_buf, vl, "jps") { bench_mode = 1i32 }
        else if slice_eq_str(arg_buf, vl, "astar") { bench_mode = 2i32 }
        else if slice_eq_str(arg_buf, vl, "flow") { bench_mode = 3i32 }
        else {
          print_str_fd(2i32, "phase_nav error: invalid --mode\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--queries") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --queries needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v <= 0i64 { print_str_fd(2i32, "phase_nav error: invalid --queries\n"); return 2i32 }
        n_queries = v as usize
      } else if slice_eq_str(arg_buf, alen, "--size") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --size needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v < 4i64 || v > 4096i64 { print_str_fd(2i32, "phase_nav error: invalid --size\n"); return 2i32 }
        map_sz = v as usize
      } else if slice_eq_str(arg_buf, alen, "--flow-size") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --flow-size needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v < 4i64 || v > 4096i64 { print_str_fd(2i32, "phase_nav error: invalid --flow-size\n"); return 2i32 }
        flow_sz = v as usize
      } else if slice_eq_str(arg_buf, alen, "--flow-count") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --flow-count needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v <= 0i64 || v > 128i64 { print_str_fd(2i32, "phase_nav error: invalid --flow-count\n"); return 2i32 }
        flow_cnt = v as usize
      } else if slice_eq_str(arg_buf, alen, "--ticks") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --ticks needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v <= 0i64 { print_str_fd(2i32, "phase_nav error: invalid --ticks\n"); return 2i32 }
        max_ticks = v as usize
      } else if slice_eq_str(arg_buf, alen, "--seed") {
        if ((ai + 1usize) as i64) >= argc { print_str_fd(2i32, "phase_nav error: --seed needs int\n"); return 2i32 }
        ai = ai + 1usize
        let vl: usize = cli_arg_bytes(ai, arg_buf) as usize
        let v: i64 = parse_u64_strict(arg_buf, 0usize, vl)
        if v < 0i64 { print_str_fd(2i32, "phase_nav error: invalid --seed\n"); return 2i32 }
        seed = v as u64
      } else if alen > 0usize && arg_buf[0] == 45u8 {
        print_str_fd(2i32, "phase_nav error: unknown flag\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "query") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, alen, "flow") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, alen, "crowd") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, alen, "bench") { cmd = 4i32 }
        else if slice_eq_str(arg_buf, alen, "render") { cmd = 5i32 }
        else if slice_eq_str(arg_buf, alen, "selftest") { cmd = 6i32 }
        else {
          print_str_fd(2i32, "phase_nav error: unknown subcommand\n")
          return 2i32
        }
      } else {
        if n_pos == 0usize {
          for k in 0usize..alen { pos0[k] = arg_buf[k] }
          pos0[alen] = 0u8
          pos0_len = alen
        } else if n_pos < 8usize {
          let iv: i64 = parse_u64_strict(arg_buf, 0usize, alen)
          if iv < 0i64 {
            print_str_fd(2i32, "phase_nav error: invalid integer coordinate/count\n")
            return 1i32
          }
          pos_i[n_pos] = iv
        }
        n_pos = n_pos + 1usize
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 7i32 {
      print_usage(color)
      return 0i32
    }
    if cmd == 6i32 { return run_selftest(color) }
    if cmd == 4i32 { return run_bench(bench_mode, n_queries, map_sz, flow_sz, flow_cnt, use_par, seed, color) }
    if cmd == 5i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_nav error: render requires <out.png>\n")
        return 2i32
      }
      return render_quantum_png(pos0, seed, color)
    }

    // Load map from gen: spec or ASCII file for query / flow / crowd
    let gen_p: &mut [i64] = alloc<i64>(4usize) in app
    let is_gen: bool = parse_gen_spec(pos0, pos0_len, gen_p)
    let mut mw: usize = 0usize
    let mut mh: usize = 0usize
    if is_gen {
      mw = gen_p[1] as usize
      mh = gen_p[2] as usize
    } else {
      let wh: &mut [usize] = alloc<usize>(2usize) in app
      let rc: i32 = load_ascii_map_dims(pos0, wh)
      if rc != 0i32 {
        print_str_fd(2i32, "phase_nav error: invalid or unreadable map\n")
        return 1i32
      }
      mw = wh[0]
      mh = wh[1]
    }
    let total: usize = mw * mh
    let grid: &mut [u8] = alloc<u8>(total) in app
    if is_gen {
      generate_map(gen_p[0] as i32, mw, mh, gen_p[3] as u64, grid)
    } else {
      let _rc2: i32 = load_ascii_map_data(pos0, mw, mh, grid)
    }

    if cmd == 1i32 {
      if n_pos != 5usize {
        print_str_fd(2i32, "phase_nav error: query requires <map_spec> <sx> <sy> <gx> <gy>\n")
        return 2i32
      }
      let sx: i64 = pos_i[1]
      let sy: i64 = pos_i[2]
      let gx: i64 = pos_i[3]
      let gy: i64 = pos_i[4]
      if sx < 0i64 || sy < 0i64 || gx < 0i64 || gy < 0i64 || (sx as usize) >= mw || (sy as usize) >= mh || (gx as usize) >= mw || (gy as usize) >= mh {
        print_str_fd(2i32, "phase_nav error: coordinates out of bounds\n")
        return 1i32
      }
      if !cell_walkable(grid, mw, mh, sx as i32, sy as i32) || !cell_walkable(grid, mw, mh, gx as i32, gy as i32) {
        print_str_fd(2i32, "phase_nav error: start or goal is blocked by a wall\n")
        return 1i32
      }
      let g_score: &mut [u32] = alloc<u32>(total) in app
      let stamp: &mut [u32] = alloc<u32>(total) in app
      let closed: &mut [u32] = alloc<u32>(total) in app
      let parent: &mut [i32] = alloc<i32>(total) in app
      let pdir_arr: &mut [u8] = alloc<u8>(total) in app
      let heap: &mut [u64] = alloc<u64>(total * 4usize + 16usize) in app
      let hlen: &mut [usize] = alloc<usize>(1usize) in app
      let exp_j: &mut [u64] = alloc<u64>(1usize) in app
      let exp_a: &mut [u64] = alloc<u64>(1usize) in app
      for i in 0usize..total { stamp[i] = 0u32; closed[i] = 0u32 }

      let mut cj: i64 = -1i64
      let mut ca: i64 = -1i64
      if algo == 0i32 || algo == 2i32 {
        let jump: &mut [i16] = alloc<i16>(total * 8usize) in app
        jps_precompute(grid, mw, mh, jump, use_par)
        cj = jps_plus_search(grid, jump, mw, mh, sx as i32, sy as i32, gx as i32, gy as i32, g_score, stamp, parent, pdir_arr, heap, hlen, 1u32, exp_j)
      }
      if algo == 1i32 || algo == 2i32 {
        ca = astar_search(grid, mw, mh, sx as i32, sy as i32, gx as i32, gy as i32, g_score, stamp, closed, parent, heap, hlen, 2u32, exp_a)
      }
      let out: &mut [u8] = alloc<u8>(512usize) in app
      let mut p: usize = emit_banner(out, 0usize, 512usize, color, "Query Result", "Octile 10/14")
      if algo == 0i32 || algo == 2i32 {
        p = b_str(out, p, 512usize, "  jps+  cost=")
        p = b_i64(out, p, 512usize, cj)
        p = b_str(out, p, 512usize, " expanded=")
        p = b_u64(out, p, 512usize, exp_j[0])
        p = b_str(out, p, 512usize, "\n")
      }
      if algo == 1i32 || algo == 2i32 {
        p = b_str(out, p, 512usize, "  astar cost=")
        p = b_i64(out, p, 512usize, ca)
        p = b_str(out, p, 512usize, " expanded=")
        p = b_u64(out, p, 512usize, exp_a[0])
        p = b_str(out, p, 512usize, "\n")
      }
      let _w: bool = write_all_fd(1i32, out, 0usize, p)
      return 0i32
    }

    if cmd == 2i32 {
      if n_pos != 3usize {
        print_str_fd(2i32, "phase_nav error: flow requires <map_spec> <gx> <gy>\n")
        return 2i32
      }
      let gx: i64 = pos_i[1]
      let gy: i64 = pos_i[2]
      if gx < 0i64 || gy < 0i64 || (gx as usize) >= mw || (gy as usize) >= mh {
        print_str_fd(2i32, "phase_nav error: goal coordinates out of bounds\n")
        return 1i32
      }
      if !cell_walkable(grid, mw, mh, gx as i32, gy as i32) {
        print_str_fd(2i32, "phase_nav error: goal is blocked by a wall\n")
        return 1i32
      }
      let dist: &mut [u32] = alloc<u32>(total) in app
      let fdir: &mut [u8] = alloc<u8>(total) in app
      let goals: &mut [usize] = alloc<usize>(1usize) in app
      goals[0] = (gy as usize) * mw + (gx as usize)
      let vis: u64 = dijkstra_flow_field(grid, mw, mh, goals, 1usize, dist, fdir, use_par)
      let mut hsum: u64 = 0u64
      let mut max_d: u32 = 0u32
      let inf: u32 = 4294967295u32
      for i in 0usize..total {
        if dist[i] != inf {
          if dist[i] > max_d { max_d = dist[i] }
          hsum = wrapping_add(hsum, (dist[i] as u64) ^ ((fdir[i] as u64) << 24u64))
        }
      }
      let out: &mut [u8] = alloc<u8>(512usize) in app
      let mut p: usize = emit_banner(out, 0usize, 512usize, color, "Dijkstra Flow-Field", "Dial O(V)")
      p = b_str(out, p, 512usize, "  reachable=")
      p = b_u64(out, p, 512usize, vis)
      p = b_str(out, p, 512usize, " max_cost=")
      p = b_u64(out, p, 512usize, max_d as u64)
      p = b_str(out, p, 512usize, " hash=0x")
      p = b_hex64(out, p, 512usize, hsum)
      p = b_str(out, p, 512usize, "\n")
      let _w: bool = write_all_fd(1i32, out, 0usize, p)
      return 0i32
    }

    if cmd == 3i32 {
      if n_pos != 4usize {
        print_str_fd(2i32, "phase_nav error: crowd requires <map_spec> <n_agents> <gx> <gy>\n")
        return 2i32
      }
      let n_ag_i: i64 = pos_i[1]
      let gx: i64 = pos_i[2]
      let gy: i64 = pos_i[3]
      if n_ag_i <= 0i64 || gx < 0i64 || gy < 0i64 || (gx as usize) >= mw || (gy as usize) >= mh {
        print_str_fd(2i32, "phase_nav error: invalid crowd parameters or OOB goal\n")
        return 1i32
      }
      if !cell_walkable(grid, mw, mh, gx as i32, gy as i32) {
        print_str_fd(2i32, "phase_nav error: goal is blocked by a wall\n")
        return 1i32
      }
      let n_ag: usize = n_ag_i as usize
      let dist: &mut [u32] = alloc<u32>(total) in app
      let fdir: &mut [u8] = alloc<u8>(total) in app
      let goals: &mut [usize] = alloc<usize>(1usize) in app
      goals[0] = (gy as usize) * mw + (gx as usize)
      let _vis: u64 = dijkstra_flow_field(grid, mw, mh, goals, 1usize, dist, fdir, use_par)

      let ax: &mut [i32] = alloc<i32>(n_ag) in app
      let ay: &mut [i32] = alloc<i32>(n_ag) in app
      let occ_init: &mut [u8] = alloc<u8>(total) in app
      for i in 0usize..total { occ_init[i] = 0u8 }
      let mut placed: usize = 0usize
      let mut st: u64 = splitmix64(seed ^ 555555u64)
      let mut tries: usize = 0usize
      while placed < n_ag && tries < total * 8usize + 1000usize {
        st = splitmix64(st)
        let x: usize = (st % (mw as u64)) as usize
        st = splitmix64(st)
        let y: usize = (st % (mh as u64)) as usize
        let idx: usize = y * mw + x
        if grid[idx] == 0u8 && occ_init[idx] == 0u8 && dist[idx] < 4294967295u32 && dist[idx] > 0u32 {
          occ_init[idx] = 1u8
          ax[placed] = x as i32
          ay[placed] = y as i32
          placed = placed + 1usize
        }
        tries = tries + 1usize
      }
      let stats: &mut [u64] = alloc<u64>(5usize) in app
      simulate_crowd(grid, dist, fdir, mw, mh, ax, ay, placed, max_ticks, stats)
      let out: &mut [u8] = alloc<u8>(512usize) in app
      let mut p: usize = emit_banner(out, 0usize, 512usize, color, "Multi-Agent Crowd Routing", "0-Overlap")
      p = b_str(out, p, 512usize, "  agents=")
      p = b_u64(out, p, 512usize, placed as u64)
      p = b_str(out, p, 512usize, " arrived=")
      p = b_u64(out, p, 512usize, stats[0])
      p = b_str(out, p, 512usize, " moves=")
      p = b_u64(out, p, 512usize, stats[1])
      p = b_str(out, p, 512usize, " ticks=")
      p = b_u64(out, p, 512usize, stats[4])
      p = b_str(out, p, 512usize, " overlaps=")
      p = b_u64(out, p, 512usize, stats[2])
      p = b_str(out, p, 512usize, " wall_hits=")
      p = b_u64(out, p, 512usize, stats[3])
      p = b_str(out, p, 512usize, "\n")
      let _w: bool = write_all_fd(1i32, out, 0usize, p)
      return if stats[2] == 0u64 && stats[3] == 0u64 { 0i32 } else { 1i32 }
    }

    return 0i32
  }
}
