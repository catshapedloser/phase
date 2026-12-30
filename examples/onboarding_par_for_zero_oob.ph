// Onboarding Example: Region Slices, Data-Race-Free `par for`, and Zero-OOB Proofs.
// Verified with:
//   phasec check   examples/onboarding_par_for_zero_oob.ph
//   phasec fmt --check examples/onboarding_par_for_zero_oob.ph
//   phasec verify  examples/onboarding_par_for_zero_oob.ph
//   phasec emit-ir --opt-level 3 examples/onboarding_par_for_zero_oob.ph | grep -c idx_oob
//   phasec run     examples/onboarding_par_for_zero_oob.ph
fn check_grid_dims(rows: usize, cols: usize) -> i32
  requires rows == 128 && cols == 64
{
  return 1;
}

fn affine_cell_value(row: usize, col: usize, cols: usize) -> i64
  requires row < 128 && col < 64 && cols == 64
{
  return ((row * cols + col) % 97) as i64;
}

fn main() -> i64 {
  let rows: usize = 128
  let cols: usize = 64
  let total: usize = 8192
  let _ok: i32 = check_grid_dims(rows, cols)
  region r {
    let grid: &mut [i64] = alloc<i64>(total) in r
    let row_sums: &mut [i64] = alloc<i64>(rows) in r
    par for row in 0..rows {
      let base: usize = row * cols
      let mut acc: i64 = 0
      for col in 0..cols {
        let idx: usize = base + col
        let v: i64 = (idx % 97 + 1) as i64
        grid[idx] = v
        acc = acc + v;
      }
      row_sums[row] = acc;
    }
    let mut grand: i64 = 0
    for row in 0..rows {
      grand = grand + row_sums[row];
    }
    print_i64(grand);
  }
  return 0;
}
