// Deterministic parity test: optional trailing semicolons after region, bare block,
// if, for, and while statements (matching real runtime_memory benchmarks).

fn compute_semis(n: i64) -> i64 {
  let mut acc: i64 = 0;
  for i in 0..n {
    region r {
      let buf = alloc<i64>(8) in r;
      buf[0] = i + 1;
      acc += buf[0];
    };
  };
  let mut j: i64 = 0;
  while j < 3 {
    {
      acc += j;
    };
    if j == 2 {
      acc += 10;
    };
    j += 1;
  };
  return acc;
}

fn test_block_semicolons() {
  assert(compute_semis(10) == 68);
}

fn main() -> i64 {
  return compute_semis(10);
}
