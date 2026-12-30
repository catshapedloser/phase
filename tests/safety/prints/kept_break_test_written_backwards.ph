// prints: 12 7
// fixed: not yet, found 2026-12-22: a silent wrong answer at -O3, the loop tells LLVM the opposite of its break
fn main() -> i32 {
  region r {
    let n: usize = 63usize + (cli_arg_count() as usize)
    let oz: &mut [usize] = alloc<usize>(n) in r
    par for i in 2usize..n {
      let mut v28: usize = i
      let mut v29: usize = 7usize
      for v31 in 0usize..(i % 6usize) {
        v28 = v29
        if ((v29 % 8usize)) <= (i) { break }
      }
      oz[i] = v28
    }
    print_i64(oz[12] as i64)
    print_i64(oz[13] as i64)
  }
  return 0
}
