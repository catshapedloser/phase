// Deterministic parity test: trailing commas in multi-arg & nested function calls
// plus zero-arg fn test_*() auto-discovery (matching Stage-0 phasec test).

fn mix4(a: i64, b: i64, c: i64, d: i64,) -> i64 {
  return a * 10 + b * 4 + c * 2 + d;
}

fn add2(x: i64, y: i64) -> i64 {
  return x + y;
}

fn test_trailing_comma_nested_calls() {
  let v: i64 = mix4(
    add2(2, 3,),
    add2(1, 2,),
    1,
    2,
  );
  assert(v == 66);
}

fn main() -> i64 {
  let ans: i64 = mix4(
    add2(2, 3,),
    add2(1, 2,),
    1,
    2,
  );
  return ans;
}
