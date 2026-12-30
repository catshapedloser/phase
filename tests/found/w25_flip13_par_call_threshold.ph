// Flip-13 Compiler Reproducer 3:
// `#tile(60) par for s in 0usize..n_shards` with `n_shards = 60` falls back
// to serial execution when the work loop is inside a called helper function,
// because `phase-par` `collector.has_inner_loop` only inspects the syntactic
// body of the `par for` loop (observed in phase_pgwire `run_bench_par` and
// phase_qem_mesh `bench_meshes_par`). Inlining a loop in the `par for` body
// enables 15-core GCD dispatch without needing a 1024x padded span.

fn shard_work(s: usize) -> u64 {
  let mut acc: u64 = s as u64
  for i in 0usize..1000usize {
    acc = acc * 6364136223846793005u64 + (i as u64) + 1u64
  }
  acc
}

#tile(60)
fn run_par_via_helper(n_shards: usize, out: &mut [u64]) -> ()
  requires out.len() >= n_shards
{
  par for s in 0usize..n_shards {
    out[s] = shard_work(s)
  }
}

fn main() -> i32 {
  region r {
    let mut out = alloc<u64>(60usize) in r
    run_par_via_helper(60usize, out)
    if out[0usize] != out[1usize] { 0i32 } else { 1i32 }
  }
}
