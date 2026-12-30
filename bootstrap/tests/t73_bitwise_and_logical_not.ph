fn flip_bool(b: bool) -> bool {
  !b
}

fn bitnot_mask(x: i64) -> i64 {
  (!x) & 255
}

fn main() -> i32 {
  let z: i64 = 0
  let nz: i64 = !z
  let m: i64 = bitnot_mask(15)
  let b1: bool = flip_bool(false)
  let b2: bool = !b1
  let b3: bool = !(m == 240)
  if nz == -1 && m == 240 && b1 && !b2 && !b3 {
    return 73
  }
  1
}
