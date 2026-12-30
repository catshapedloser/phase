// w38_flip_const_offset_bce.ph - Minimal reproducer for Phase BCE verifier gap.
// Named `const` offsets inside `world[base + B_Y]` are NOT folded by the
// verifier's bounds-check elision pass, leaving checked BCEs even when
// `if base + 7usize < wlen` is in scope. Writing literal `1usize` instead of
// `B_Y` elides 100% of checks (`checked_bounds_checks (0)`).
// Also, `if a + 7usize < world.len` (reading `.len` directly) and compound
// `&&` guards do not elide checks; hoisting `let wlen: usize = world.len` and
// nesting single-predicate `if` guards does.
// Pure ASCII, 0 unsafe.

const WORLD_LEN: usize = 7168usize
const OFF_BODIES: usize = 0usize
const BODY_STRIDE: usize = 16usize
const B_X: usize = 0usize
const B_Y: usize = 1usize
const B_VX: usize = 3usize

// Leaves 3 checked BCEs (const offsets B_X, B_Y, B_VX are not folded).
pub fn sum_const_offsets(world: &mut [f64], nc: usize) -> f64
  requires world.len >= WORLD_LEN
{
  let wlen: usize = world.len
  let mut s: f64 = 0.0f64
  for ci in 0usize..nc {
    let cb: usize = 1408usize + ci * 16usize
    if cb + 15usize < wlen {
      let a: usize = (world[cb] as i32) as usize
      let b: usize = (world[cb + 1usize] as i32) as usize
      let ba: usize = OFF_BODIES + a * BODY_STRIDE
      let bb: usize = OFF_BODIES + b * BODY_STRIDE
      if ba + 7usize < wlen {
        if bb + 7usize < wlen {
          s = s + world[ba + B_X] + world[ba + B_Y] + world[bb + B_VX]
        }
      }
    }
  }
  s
}

// Achieves 0 checked BCEs (literal offsets are folded by the verifier).
pub fn sum_literal_offsets(world: &mut [f64], nc: usize) -> f64
  requires world.len >= WORLD_LEN
{
  let wlen: usize = world.len
  let mut s: f64 = 0.0f64
  for ci in 0usize..nc {
    let cb: usize = 1408usize + ci * 16usize
    if cb + 15usize < wlen {
      let a: usize = (world[cb] as i32) as usize
      let b: usize = (world[cb + 1usize] as i32) as usize
      let ba: usize = OFF_BODIES + a * BODY_STRIDE
      let bb: usize = OFF_BODIES + b * BODY_STRIDE
      if ba + 7usize < wlen {
        if bb + 7usize < wlen {
          s = s + world[ba] + world[ba + 1usize] + world[bb + 3usize]
        }
      }
    }
  }
  s
}
