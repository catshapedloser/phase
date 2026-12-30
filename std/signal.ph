// std/signal.ph: Pure safe Phase fine-grained reactive DAG (SolidJS Signals / Svelte 5 Runes).
// Glitch-free topological propagation via min-rank dirty heap, early-cutoff memoization,
// atomic multi-source batching, and fail-closed cycle detection.

pub const SIG_OK: i64 = 0
pub const SIG_ERR_INVALID_NODE: i64 = -1
pub const SIG_ERR_NOT_SOURCE: i64 = -2
pub const SIG_ERR_NOT_DERIVED: i64 = -3
pub const SIG_ERR_CYCLE: i64 = -4
pub const SIG_ERR_DIV_ZERO: i64 = -5
pub const SIG_ERR_BAD_OP: i64 = -6
pub const SIG_ERR_OVERFLOW: i64 = -7

pub const SIG_KIND_SOURCE: i64 = 0
pub const SIG_KIND_DERIVED: i64 = 1

pub const SIG_OP_NONE: i64 = 0
pub const SIG_OP_ADD: i64 = 1
pub const SIG_OP_SUB: i64 = 2
pub const SIG_OP_MUL: i64 = 3
pub const SIG_OP_DIV: i64 = 4
pub const SIG_OP_MIN: i64 = 5
pub const SIG_OP_MAX: i64 = 6
pub const SIG_OP_GT: i64 = 7
pub const SIG_OP_EQ: i64 = 8
pub const SIG_OP_NEG: i64 = 9
pub const SIG_OP_ABS: i64 = 10
pub const SIG_OP_SQUARE: i64 = 11
pub const SIG_OP_SCALE: i64 = 12
pub const SIG_OP_CLAMP: i64 = 13
pub const SIG_OP_LINEAR2: i64 = 14
pub const SIG_OP_SELECT: i64 = 15

pub const SIG_NO_PARENT: usize = 18446744073709551615

pub struct SignalGraph {
  pub kind: tensor<i64>[0],
  pub op: tensor<i64>[0],
  pub p0: tensor<usize>[0],
  pub p1: tensor<usize>[0],
  pub p2: tensor<usize>[0],
  pub k0: tensor<i64>[0],
  pub k1: tensor<i64>[0],
  pub bias: tensor<i64>[0],
  pub val: tensor<i64>[0],
  pub ver: tensor<u64>[0],
  pub eval_count: tensor<u64>[0],
  pub topo_rank: tensor<usize>[0],
  pub topo_depth: tensor<usize>[0],
  pub topo_order: tensor<usize>[0],
  pub dirty_src: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
  pub epoch: u64,
  pub batch_depth: i64,
  pub last_err: i64,
  pub glitch_count: u64,
  pub topo_valid: bool,
}

pub fn signal_graph_new() -> SignalGraph {
  let cap: usize = 32
  SignalGraph(
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<usize>[cap](SIG_NO_PARENT),
    tensor<usize>[cap](SIG_NO_PARENT),
    tensor<usize>[cap](SIG_NO_PARENT),
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<i64>[cap](0),
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<usize>[cap](0),
    tensor<usize>[cap](0),
    tensor<usize>[cap](0),
    tensor<u8>[cap](0u8),
    0,
    cap,
    0u64,
    0,
    SIG_OK,
    0u64,
    true,
  )
}

pub fn signal_graph() -> SignalGraph {
  signal_graph_new()
}

fn sig_reserve(g: &mut SignalGraph, need: usize) {
  if need <= g.cap {
    return
  }
  let mut ncap = if g.cap < 32 { 32 } else { g.cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut n_kind = tensor<i64>[ncap](0)
  let mut n_op = tensor<i64>[ncap](0)
  let mut n_p0 = tensor<usize>[ncap](SIG_NO_PARENT)
  let mut n_p1 = tensor<usize>[ncap](SIG_NO_PARENT)
  let mut n_p2 = tensor<usize>[ncap](SIG_NO_PARENT)
  let mut n_k0 = tensor<i64>[ncap](0)
  let mut n_k1 = tensor<i64>[ncap](0)
  let mut n_bias = tensor<i64>[ncap](0)
  let mut n_val = tensor<i64>[ncap](0)
  let mut n_ver = tensor<u64>[ncap](0u64)
  let mut n_eval = tensor<u64>[ncap](0u64)
  let mut n_rank = tensor<usize>[ncap](0)
  let mut n_depth = tensor<usize>[ncap](0)
  let mut n_order = tensor<usize>[ncap](0)
  let mut n_dsrc = tensor<u8>[ncap](0u8)

  let okind = g.kind.as_flat()
  let oop = g.op.as_flat()
  let op0 = g.p0.as_flat()
  let op1 = g.p1.as_flat()
  let op2 = g.p2.as_flat()
  let ok0 = g.k0.as_flat()
  let ok1 = g.k1.as_flat()
  let obias = g.bias.as_flat()
  let oval = g.val.as_flat()
  let over = g.ver.as_flat()
  let oeval = g.eval_count.as_flat()
  let orank = g.topo_rank.as_flat()
  let odepth = g.topo_depth.as_flat()
  let oorder = g.topo_order.as_flat()
  let odsrc = g.dirty_src.as_flat()

  for i in 0..g.n {
    n_kind[i] = okind[i]
    n_op[i] = oop[i]
    n_p0[i] = op0[i]
    n_p1[i] = op1[i]
    n_p2[i] = op2[i]
    n_k0[i] = ok0[i]
    n_k1[i] = ok1[i]
    n_bias[i] = obias[i]
    n_val[i] = oval[i]
    n_ver[i] = over[i]
    n_eval[i] = oeval[i]
    n_rank[i] = orank[i]
    n_depth[i] = odepth[i]
    n_order[i] = oorder[i]
    n_dsrc[i] = odsrc[i]
  }

  g.kind = n_kind
  g.op = n_op
  g.p0 = n_p0
  g.p1 = n_p1
  g.p2 = n_p2
  g.k0 = n_k0
  g.k1 = n_k1
  g.bias = n_bias
  g.val = n_val
  g.ver = n_ver
  g.eval_count = n_eval
  g.topo_rank = n_rank
  g.topo_depth = n_depth
  g.topo_order = n_order
  g.dirty_src = n_dsrc
  g.cap = ncap
}

fn sig_node_has_parent(g: &SignalGraph, child: usize, parent: usize) -> bool {
  if child >= g.n {
    return false
  }
  let p0 = g.p0.as_flat()
  let p1 = g.p1.as_flat()
  let p2 = g.p2.as_flat()
  if p0[child] == parent || p1[child] == parent || p2[child] == parent {
    return true
  }
  false
}

fn sig_eval_node(g: &mut SignalGraph, id: usize, out_val: &mut i64) -> i64 {
  if id >= g.n {
    return SIG_ERR_INVALID_NODE
  }
  let op_f = g.op.as_flat()
  let p0_f = g.p0.as_flat()
  let p1_f = g.p1.as_flat()
  let p2_f = g.p2.as_flat()
  let k0_f = g.k0.as_flat()
  let k1_f = g.k1.as_flat()
  let bias_f = g.bias.as_flat()
  let val_f = g.val.as_flat()

  let op = op_f[id]
  let i0 = p0_f[id]
  let i1 = p1_f[id]
  let i2 = p2_f[id]
  let a = if i0 < g.n { val_f[i0] } else { 0 }
  let b = if i1 < g.n { val_f[i1] } else { 0 }
  let c = if i2 < g.n { val_f[i2] } else { 0 }
  let k0 = k0_f[id]
  let k1 = k1_f[id]
  let bias = bias_f[id]

  if op == SIG_OP_ADD {
    *out_val = a + b
    return SIG_OK
  }
  if op == SIG_OP_SUB {
    *out_val = a - b
    return SIG_OK
  }
  if op == SIG_OP_MUL {
    *out_val = a * b
    return SIG_OK
  }
  if op == SIG_OP_DIV {
    if b == 0 {
      return SIG_ERR_DIV_ZERO
    }
    if a == -9223372036854775807 - 1 && b == -1 {
      return SIG_ERR_OVERFLOW
    }
    *out_val = a / b
    return SIG_OK
  }
  if op == SIG_OP_MIN {
    *out_val = if a < b { a } else { b }
    return SIG_OK
  }
  if op == SIG_OP_MAX {
    *out_val = if a > b { a } else { b }
    return SIG_OK
  }
  if op == SIG_OP_GT {
    *out_val = if a > b { 1 } else { 0 }
    return SIG_OK
  }
  if op == SIG_OP_EQ {
    *out_val = if a == b { 1 } else { 0 }
    return SIG_OK
  }
  if op == SIG_OP_NEG {
    *out_val = -a
    return SIG_OK
  }
  if op == SIG_OP_ABS {
    *out_val = if a < 0 { -a } else { a }
    return SIG_OK
  }
  if op == SIG_OP_SQUARE {
    *out_val = a * a
    return SIG_OK
  }
  if op == SIG_OP_SCALE {
    *out_val = a * k0 + bias
    return SIG_OK
  }
  if op == SIG_OP_CLAMP {
    let mut r = a
    if r < k0 { r = k0 }
    if r > k1 { r = k1 }
    *out_val = r
    return SIG_OK
  }
  if op == SIG_OP_LINEAR2 {
    *out_val = a * k0 + b * k1 + bias
    return SIG_OK
  }
  if op == SIG_OP_SELECT {
    *out_val = if a != 0 { b } else { c }
    return SIG_OK
  }
  SIG_ERR_BAD_OP
}

// Kahn's topological sort: validates acyclicity and computes exact topo_order,
// topo_rank, and topo_depth for all nodes. Fail-closed on any cycle.
pub fn signal_validate_dag(g: &mut SignalGraph) -> bool {
  let n = g.n
  if n == 0 {
    g.topo_valid = true
    g.last_err = SIG_OK
    return true
  }
  let mut indeg = tensor<usize>[n](0)
  let mut queue = tensor<usize>[n](0)
  let mut qh: usize = 0
  let mut qt: usize = 0

  let p0 = g.p0.as_flat()
  let p1 = g.p1.as_flat()
  let p2 = g.p2.as_flat()

  for i in 0..n {
    let mut deg: usize = 0
    let a = p0[i]
    let b = p1[i]
    let c = p2[i]
    if a < n { deg += 1 }
    if b < n && b != a { deg += 1 }
    if c < n && c != a && c != b { deg += 1 }
    indeg[i] = deg
    if deg == 0 {
      queue[qt] = i
      qt += 1
    }
  }

  let mut new_order = tensor<usize>[n](0)
  let mut new_rank = tensor<usize>[n](0)
  let mut new_depth = tensor<usize>[n](0)
  let mut visited: usize = 0

  while qh < qt {
    let u = queue[qh]
    qh += 1
    new_order[visited] = u
    new_rank[u] = visited
    visited += 1
    let du = new_depth[u]

    for v in 0..n {
      let a = p0[v]
      let b = p1[v]
      let c = p2[v]
      if a == u || b == u || c == u {
        let cand_depth = du + 1
        if cand_depth > new_depth[v] {
          new_depth[v] = cand_depth
        }
        if indeg[v] > 0 {
          indeg[v] = indeg[v] - 1
          if indeg[v] == 0 {
            queue[qt] = v
            qt += 1
          }
        }
      }
    }
  }

  if visited != n {
    g.topo_valid = false
    g.last_err = SIG_ERR_CYCLE
    return false
  }

  let mut order_m = g.topo_order.as_flat_mut()
  let mut rank_m = g.topo_rank.as_flat_mut()
  let mut depth_m = g.topo_depth.as_flat_mut()
  for i in 0..n {
    order_m[i] = new_order[i]
    rank_m[i] = new_rank[i]
    depth_m[i] = new_depth[i]
  }
  g.topo_valid = true
  g.last_err = SIG_OK
  true
}

// Check if `target` is reachable from `start` following parent->child edges.
// If reachable, adding edge target -> start creates a cycle.
fn sig_reaches(g: &SignalGraph, start: usize, target: usize) -> bool {
  if start >= g.n || target >= g.n {
    return false
  }
  if start == target {
    return true
  }
  let n = g.n
  let mut seen = tensor<u8>[n](0u8)
  let mut stack = tensor<usize>[n](0)
  let mut top: usize = 0
  seen[start] = 1u8
  stack[top] = start
  top += 1

  while top > 0 {
    top -= 1
    let u = stack[top]
    for v in 0..n {
      if seen[v] == 0u8 && sig_node_has_parent(g, v, u) {
        if v == target {
          return true
        }
        seen[v] = 1u8
        stack[top] = v
        top += 1
      }
    }
  }
  false
}

fn sig_heap_push(
  heap_node: &mut [usize],
  heap_rank: &mut [usize],
  hlen: &mut usize,
  node: usize,
  rank: usize,
) {
  let mut idx = *hlen
  heap_node[idx] = node
  heap_rank[idx] = rank
  *hlen = idx + 1
  while idx > 0 {
    let parent_idx = (idx - 1) / 2
    if heap_rank[parent_idx] <= heap_rank[idx] {
      break
    }
    let tn = heap_node[parent_idx]
    let tr = heap_rank[parent_idx]
    heap_node[parent_idx] = heap_node[idx]
    heap_rank[parent_idx] = heap_rank[idx]
    heap_node[idx] = tn
    heap_rank[idx] = tr
    idx = parent_idx
  }
}

fn sig_heap_pop(
  heap_node: &mut [usize],
  heap_rank: &mut [usize],
  hlen: &mut usize,
) -> usize {
  let top = heap_node[0]
  let nlen = *hlen - 1
  *hlen = nlen
  if nlen == 0 {
    return top
  }
  heap_node[0] = heap_node[nlen]
  heap_rank[0] = heap_rank[nlen]
  let mut idx: usize = 0
  while true {
    let l = idx * 2 + 1
    let r = idx * 2 + 2
    let mut best = idx
    if l < nlen && heap_rank[l] < heap_rank[best] {
      best = l
    }
    if r < nlen && heap_rank[r] < heap_rank[best] {
      best = r
    }
    if best == idx {
      break
    }
    let tn = heap_node[idx]
    let tr = heap_rank[idx]
    heap_node[idx] = heap_node[best]
    heap_rank[idx] = heap_rank[best]
    heap_node[best] = tn
    heap_rank[best] = tr
    idx = best
  }
  top
}

// Fine-grained min-rank propagation from all currently marked dirty_src nodes.
// Guarantees every affected derived node evaluates at most once in strict
// topological order, with zero glitches and early-cutoff memoization.
fn sig_propagate_dirty(g: &mut SignalGraph) -> bool {
  if !g.topo_valid {
    if !signal_validate_dag(g) {
      return false
    }
  }
  let n = g.n
  if n == 0 {
    return true
  }
  let mut in_heap = tensor<u8>[n](0u8)
  let mut heap_node = tensor<usize>[n](0)
  let mut heap_rank = tensor<usize>[n](0)
  let mut hlen: usize = 0

  // Seed min-heap with direct dependents of every changed source.
  for s in 0..n {
    let ds_f = g.dirty_src.as_flat()
    let is_d = ds_f[s] != 0u8
    if is_d {
      let mut ds_m = g.dirty_src.as_flat_mut()
      ds_m[s] = 0u8
      for v in 0..n {
        if in_heap[v] == 0u8 && sig_node_has_parent(g, v, s) {
          let rk_f = g.topo_rank.as_flat()
          let rk = rk_f[v]
          in_heap[v] = 1u8
          sig_heap_push(heap_node.as_flat_mut(), heap_rank.as_flat_mut(), &mut hlen, v, rk)
        }
      }
    }
  }

  let mut ok = true
  while hlen > 0 {
    let u = sig_heap_pop(heap_node.as_flat_mut(), heap_rank.as_flat_mut(), &mut hlen)
    in_heap[u] = 0u8

    // Glitch invariant check: no parent of u may still be pending in the heap.
    let p0_f = g.p0.as_flat()
    let p1_f = g.p1.as_flat()
    let p2_f = g.p2.as_flat()
    let p0u = p0_f[u]
    let p1u = p1_f[u]
    let p2u = p2_f[u]
    let g0 = p0u < n && in_heap[p0u] != 0u8
    let g1 = p1u < n && in_heap[p1u] != 0u8
    let g2 = p2u < n && in_heap[p2u] != 0u8
    if g0 || g1 || g2 {
      g.glitch_count = g.glitch_count + 1u64
    }

    let mut next_val: i64 = 0
    let rc = sig_eval_node(g, u, &mut next_val)
    let mut ec = g.eval_count.as_flat_mut()
    ec[u] = ec[u] + 1u64
    if rc != SIG_OK {
      g.last_err = rc
      ok = false
      continue
    }

    let vf = g.val.as_flat()
    let old_val = vf[u]
    if next_val != old_val {
      let mut vm = g.val.as_flat_mut()
      vm[u] = next_val
      let mut verm = g.ver.as_flat_mut()
      verm[u] = g.epoch
      for v in 0..n {
        if in_heap[v] == 0u8 && sig_node_has_parent(g, v, u) {
          let rk_f = g.topo_rank.as_flat()
          let rk = rk_f[v]
          in_heap[v] = 1u8
          sig_heap_push(heap_node.as_flat_mut(), heap_rank.as_flat_mut(), &mut hlen, v, rk)
        }
      }
    }
  }
  ok
}

pub fn signal(g: &mut SignalGraph, initial: i64) -> usize {
  sig_reserve(g, g.n + 1)
  let id = g.n
  g.n = id + 1
  let mut km = g.kind.as_flat_mut()
  km[id] = SIG_KIND_SOURCE
  let mut opm = g.op.as_flat_mut()
  opm[id] = SIG_OP_NONE
  let mut p0m = g.p0.as_flat_mut()
  p0m[id] = SIG_NO_PARENT
  let mut p1m = g.p1.as_flat_mut()
  p1m[id] = SIG_NO_PARENT
  let mut p2m = g.p2.as_flat_mut()
  p2m[id] = SIG_NO_PARENT
  let mut vm = g.val.as_flat_mut()
  vm[id] = initial
  let mut verm = g.ver.as_flat_mut()
  verm[id] = g.epoch
  let mut ecm = g.eval_count.as_flat_mut()
  ecm[id] = 0u64
  let mut rm = g.topo_rank.as_flat_mut()
  rm[id] = id
  let mut dm = g.topo_depth.as_flat_mut()
  dm[id] = 0
  let mut ordm = g.topo_order.as_flat_mut()
  ordm[id] = id
  g.last_err = SIG_OK
  id
}

fn sig_add_derived_raw(
  g: &mut SignalGraph,
  op: i64,
  p0: usize,
  p1: usize,
  p2: usize,
  k0: i64,
  k1: i64,
  bias: i64,
) -> usize {
  if p0 >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return SIG_NO_PARENT
  }
  if p1 != SIG_NO_PARENT && p1 >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return SIG_NO_PARENT
  }
  if p2 != SIG_NO_PARENT && p2 >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return SIG_NO_PARENT
  }
  let needs_p1 = (op >= SIG_OP_ADD && op <= SIG_OP_EQ) || op == SIG_OP_LINEAR2 || op == SIG_OP_SELECT
  if needs_p1 && p1 == SIG_NO_PARENT {
    g.last_err = SIG_ERR_INVALID_NODE
    return SIG_NO_PARENT
  }
  if op == SIG_OP_SELECT && p2 == SIG_NO_PARENT {
    g.last_err = SIG_ERR_INVALID_NODE
    return SIG_NO_PARENT
  }

  sig_reserve(g, g.n + 1)
  let id = g.n
  g.n = id + 1
  let mut km = g.kind.as_flat_mut()
  km[id] = SIG_KIND_DERIVED
  let mut opm = g.op.as_flat_mut()
  opm[id] = op
  let mut p0m = g.p0.as_flat_mut()
  p0m[id] = p0
  let mut p1m = g.p1.as_flat_mut()
  p1m[id] = p1
  let mut p2m = g.p2.as_flat_mut()
  p2m[id] = p2
  let mut k0m = g.k0.as_flat_mut()
  k0m[id] = k0
  let mut k1m = g.k1.as_flat_mut()
  k1m[id] = k1
  let mut bm = g.bias.as_flat_mut()
  bm[id] = bias

  let mut init_val: i64 = 0
  let rc = sig_eval_node(g, id, &mut init_val)
  if rc != SIG_OK {
    g.n = id
    g.last_err = rc
    return SIG_NO_PARENT
  }
  let mut vm = g.val.as_flat_mut()
  vm[id] = init_val
  let mut verm = g.ver.as_flat_mut()
  verm[id] = g.epoch
  let mut ecm = g.eval_count.as_flat_mut()
  ecm[id] = 1u64

  let df = g.topo_depth.as_flat()
  let mut d = df[p0] + 1
  if p1 < id {
    let d1 = df[p1] + 1
    if d1 > d { d = d1 }
  }
  if p2 < id {
    let d2 = df[p2] + 1
    if d2 > d { d = d2 }
  }
  let mut dm = g.topo_depth.as_flat_mut()
  dm[id] = d
  let mut rm = g.topo_rank.as_flat_mut()
  rm[id] = id
  let mut om = g.topo_order.as_flat_mut()
  om[id] = id
  g.last_err = SIG_OK
  id
}

pub fn derived(g: &mut SignalGraph, op: i64, p0: usize, p1: usize) -> usize {
  sig_add_derived_raw(g, op, p0, p1, SIG_NO_PARENT, 0, 0, 0)
}

pub fn derived_unary(g: &mut SignalGraph, op: i64, p0: usize) -> usize {
  sig_add_derived_raw(g, op, p0, SIG_NO_PARENT, SIG_NO_PARENT, 0, 0, 0)
}

pub fn derived_scale(g: &mut SignalGraph, p0: usize, scale: i64, bias: i64) -> usize {
  sig_add_derived_raw(g, SIG_OP_SCALE, p0, SIG_NO_PARENT, SIG_NO_PARENT, scale, 0, bias)
}

pub fn derived_clamp(g: &mut SignalGraph, p0: usize, lo: i64, hi: i64) -> usize {
  sig_add_derived_raw(g, SIG_OP_CLAMP, p0, SIG_NO_PARENT, SIG_NO_PARENT, lo, hi, 0)
}

pub fn derived_linear2(
  g: &mut SignalGraph,
  p0: usize,
  w0: i64,
  p1: usize,
  w1: i64,
  bias: i64,
) -> usize {
  sig_add_derived_raw(g, SIG_OP_LINEAR2, p0, p1, SIG_NO_PARENT, w0, w1, bias)
}

pub fn derived_select(g: &mut SignalGraph, cond: usize, if_true: usize, if_false: usize) -> usize {
  sig_add_derived_raw(g, SIG_OP_SELECT, cond, if_true, if_false, 0, 0, 0)
}

// Fail-closed dynamic rewiring of a derived node. Rejects self-loops and indirect
// cycles without corrupting existing edges or values.
pub fn signal_rewire(
  g: &mut SignalGraph,
  node: usize,
  op: i64,
  new_p0: usize,
  new_p1: usize,
) -> bool {
  if node >= g.n || new_p0 >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return false
  }
  if new_p1 != SIG_NO_PARENT && new_p1 >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return false
  }
  let kf = g.kind.as_flat()
  if kf[node] != SIG_KIND_DERIVED {
    g.last_err = SIG_ERR_NOT_DERIVED
    return false
  }

  // Cycle check: if `node` can reach `new_p0` or `new_p1`, connecting them forms a cycle.
  if sig_reaches(g, node, new_p0) {
    g.last_err = SIG_ERR_CYCLE
    return false
  }
  if new_p1 != SIG_NO_PARENT && sig_reaches(g, node, new_p1) {
    g.last_err = SIG_ERR_CYCLE
    return false
  }

  let op_f = g.op.as_flat()
  let p0_f = g.p0.as_flat()
  let p1_f = g.p1.as_flat()
  let p2_f = g.p2.as_flat()
  let old_op = op_f[node]
  let old_p0 = p0_f[node]
  let old_p1 = p1_f[node]
  let old_p2 = p2_f[node]

  let mut om = g.op.as_flat_mut()
  om[node] = op
  let mut p0m = g.p0.as_flat_mut()
  p0m[node] = new_p0
  let mut p1m = g.p1.as_flat_mut()
  p1m[node] = new_p1
  let mut p2m = g.p2.as_flat_mut()
  p2m[node] = SIG_NO_PARENT

  if !signal_validate_dag(g) {
    let mut om2 = g.op.as_flat_mut()
    om2[node] = old_op
    let mut p0m2 = g.p0.as_flat_mut()
    p0m2[node] = old_p0
    let mut p1m2 = g.p1.as_flat_mut()
    p1m2[node] = old_p1
    let mut p2m2 = g.p2.as_flat_mut()
    p2m2[node] = old_p2
    let _ = signal_validate_dag(g)
    g.last_err = SIG_ERR_CYCLE
    return false
  }

  let mut nv: i64 = 0
  let rc = sig_eval_node(g, node, &mut nv)
  if rc != SIG_OK {
    let mut om3 = g.op.as_flat_mut()
    om3[node] = old_op
    let mut p0m3 = g.p0.as_flat_mut()
    p0m3[node] = old_p0
    let mut p1m3 = g.p1.as_flat_mut()
    p1m3[node] = old_p1
    let mut p2m3 = g.p2.as_flat_mut()
    p2m3[node] = old_p2
    let _ = signal_validate_dag(g)
    g.last_err = rc
    return false
  }

  let vf_cur = g.val.as_flat()
  let old_val = vf_cur[node]
  g.epoch = g.epoch + 1u64
  let mut vm = g.val.as_flat_mut()
  vm[node] = nv
  let mut verm = g.ver.as_flat_mut()
  verm[node] = g.epoch
  let mut ecm = g.eval_count.as_flat_mut()
  ecm[node] = ecm[node] + 1u64
  if nv != old_val {
    let mut dsm = g.dirty_src.as_flat_mut()
    dsm[node] = 1u8
    if g.batch_depth == 0 {
      return sig_propagate_dirty(g)
    }
  }
  true
}

pub fn signal_batch_begin(g: &mut SignalGraph) {
  g.batch_depth = g.batch_depth + 1
}

pub fn signal_batch_end(g: &mut SignalGraph) -> bool {
  if g.batch_depth <= 0 {
    return true
  }
  g.batch_depth = g.batch_depth - 1
  if g.batch_depth == 0 {
    return sig_propagate_dirty(g)
  }
  true
}

pub fn set(g: &mut SignalGraph, node: usize, new_val: i64) -> bool {
  if node >= g.n {
    g.last_err = SIG_ERR_INVALID_NODE
    return false
  }
  let kf = g.kind.as_flat()
  if kf[node] != SIG_KIND_SOURCE {
    g.last_err = SIG_ERR_NOT_SOURCE
    return false
  }
  let vf = g.val.as_flat()
  let cur = vf[node]
  if cur == new_val {
    g.last_err = SIG_OK
    return true
  }
  g.epoch = g.epoch + 1u64
  let mut vm = g.val.as_flat_mut()
  vm[node] = new_val
  let mut verm = g.ver.as_flat_mut()
  verm[node] = g.epoch
  let mut dsm = g.dirty_src.as_flat_mut()
  dsm[node] = 1u8
  g.last_err = SIG_OK
  if g.batch_depth == 0 {
    return sig_propagate_dirty(g)
  }
  true
}

pub fn signal_set(g: &mut SignalGraph, node: usize, new_val: i64) -> bool {
  set(g, node, new_val)
}

pub fn get(g: &SignalGraph, node: usize) -> i64 {
  if node >= g.n {
    return 0
  }
  let vf = g.val.as_flat()
  vf[node]
}

pub fn signal_get(g: &SignalGraph, node: usize) -> i64 {
  get(g, node)
}

pub fn signal_eval_count(g: &SignalGraph, node: usize) -> u64 {
  if node >= g.n {
    return 0u64
  }
  let ef = g.eval_count.as_flat()
  ef[node]
}

pub fn signal_topo_depth(g: &SignalGraph, node: usize) -> usize {
  if node >= g.n {
    return 0
  }
  let df = g.topo_depth.as_flat()
  df[node]
}

pub fn signal_last_error(g: &SignalGraph) -> i64 {
  g.last_err
}

pub fn signal_glitches(g: &SignalGraph) -> u64 {
  g.glitch_count
}

pub fn signal_is_ok(g: &SignalGraph) -> bool {
  g.last_err == SIG_OK && g.topo_valid
}
