// std/ad.ph: Pure safe Phase automatic differentiation (Enzyme precursor).
// Forward-mode Dual numbers (add/sub/mul/div/sin/cos/exp/pow/relu + extras)
// and reverse-mode static-tape GradGraph with O(N) single-pass adjoint sweep
// and fail-closed domain / division-by-zero / invalid-node guards.

pub const AD_OK: i64 = 0
pub const AD_ERR_INVALID_NODE: i64 = -1
pub const AD_ERR_DIV_ZERO: i64 = -2
pub const AD_ERR_DOMAIN: i64 = -3

pub const AD_OP_CONST: i64 = 0
pub const AD_OP_VAR: i64 = 1
pub const AD_OP_ADD: i64 = 2
pub const AD_OP_SUB: i64 = 3
pub const AD_OP_MUL: i64 = 4
pub const AD_OP_DIV: i64 = 5
pub const AD_OP_NEG: i64 = 6
pub const AD_OP_SIN: i64 = 7
pub const AD_OP_COS: i64 = 8
pub const AD_OP_EXP: i64 = 9
pub const AD_OP_LOG: i64 = 10
pub const AD_OP_SQRT: i64 = 11
pub const AD_OP_POW: i64 = 12
pub const AD_OP_RELU: i64 = 13
pub const AD_OP_TANH: i64 = 14
pub const AD_OP_SIGMOID: i64 = 15

pub const AD_NO_NODE: usize = 18446744073709551615

// --- Part 1: Forward-Mode Dual Numbers ---

pub struct Dual {
  pub val: f64,
  pub dot: f64,
}

pub fn dual_new(val: f64, dot: f64) -> Dual {
  Dual(val, dot)
}

pub fn dual_var(val: f64) -> Dual {
  Dual(val, 1.0)
}

pub fn dual_const(val: f64) -> Dual {
  Dual(val, 0.0)
}

pub fn dual_add(a: Dual, b: Dual) -> Dual {
  Dual(a.val + b.val, a.dot + b.dot)
}

pub fn dual_sub(a: Dual, b: Dual) -> Dual {
  Dual(a.val - b.val, a.dot - b.dot)
}

pub fn dual_mul(a: Dual, b: Dual) -> Dual {
  Dual(a.val * b.val, a.dot * b.val + a.val * b.dot)
}

pub fn dual_div(a: Dual, b: Dual) -> Dual {
  let inv = 1.0 / b.val
  let q = a.val * inv
  Dual(q, (a.dot - q * b.dot) * inv)
}

pub fn dual_neg(a: Dual) -> Dual {
  Dual(-a.val, -a.dot)
}

pub fn dual_sin(a: Dual) -> Dual {
  Dual(sin(a.val), cos(a.val) * a.dot)
}

pub fn dual_cos(a: Dual) -> Dual {
  Dual(cos(a.val), -sin(a.val) * a.dot)
}

pub fn dual_exp(a: Dual) -> Dual {
  let e = exp(a.val)
  Dual(e, e * a.dot)
}

pub fn dual_log(a: Dual) -> Dual {
  Dual(log(a.val), a.dot / a.val)
}

pub fn dual_sqrt(a: Dual) -> Dual {
  let s = sqrt(a.val)
  Dual(s, 0.5 * a.dot / s)
}

pub fn dual_pow(a: Dual, p: f64) -> Dual {
  if p == 0.0 {
    return Dual(1.0, 0.0)
  }
  if p == 1.0 {
    return a
  }
  if p == 2.0 {
    return Dual(a.val * a.val, 2.0 * a.val * a.dot)
  }
  let v = pow(a.val, p)
  let dv = p * pow(a.val, p - 1.0) * a.dot
  Dual(v, dv)
}

pub fn dual_pow_dual(a: Dual, b: Dual) -> Dual {
  let v = pow(a.val, b.val)
  let d = v * (b.dot * log(a.val) + b.val * a.dot / a.val)
  Dual(v, d)
}

pub fn dual_relu(a: Dual) -> Dual {
  if a.val > 0.0 {
    a
  } else {
    Dual(0.0, 0.0)
  }
}

pub fn dual_tanh(a: Dual) -> Dual {
  let t = tanh(a.val)
  Dual(t, (1.0 - t * t) * a.dot)
}

pub fn dual_sigmoid(a: Dual) -> Dual {
  let s = 1.0 / (1.0 + exp(-a.val))
  Dual(s, s * (1.0 - s) * a.dot)
}

// --- Part 2: Reverse-Mode Static-Tape GradGraph ---

pub struct GradGraph {
  pub op: tensor<i64>[0],
  pub lhs: tensor<usize>[0],
  pub rhs: tensor<usize>[0],
  pub aux: tensor<f64>[0],
  pub val: tensor<f64>[0],
  pub grad: tensor<f64>[0],
  pub n: usize,
  pub cap: usize,
  pub err: i64,
}

pub fn ad_graph_new(initial_cap: usize) -> GradGraph {
  let cap = if initial_cap < 32 { 32 } else { initial_cap }
  GradGraph(
    tensor<i64>[cap](0),
    tensor<usize>[cap](AD_NO_NODE),
    tensor<usize>[cap](AD_NO_NODE),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    tensor<f64>[cap](0.0),
    0,
    cap,
    AD_OK,
  )
}

pub fn ad_clear(g: &mut GradGraph) {
  g.n = 0
  g.err = AD_OK
}

pub fn ad_zero_grad(g: &mut GradGraph) {
  let mut gm = g.grad.as_flat_mut()
  for i in 0..gm.len {
    if i >= g.n {
      break
    }
    gm[i] = 0.0
  }
}

fn ad_reserve(g: &mut GradGraph, need: usize) {
  if need <= g.cap {
    return
  }
  let mut ncap = if g.cap < 32 { 32 } else { g.cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut nop = tensor<i64>[ncap](0)
  let mut nl = tensor<usize>[ncap](AD_NO_NODE)
  let mut nr = tensor<usize>[ncap](AD_NO_NODE)
  let mut na = tensor<f64>[ncap](0.0)
  let mut nv = tensor<f64>[ncap](0.0)
  let mut ng = tensor<f64>[ncap](0.0)

  let oop = g.op.as_flat()
  let ol = g.lhs.as_flat()
  let or = g.rhs.as_flat()
  let oa = g.aux.as_flat()
  let ov = g.val.as_flat()
  let og = g.grad.as_flat()

  for i in 0..g.n {
    nop[i] = oop[i]
    nl[i] = ol[i]
    nr[i] = or[i]
    na[i] = oa[i]
    nv[i] = ov[i]
    ng[i] = og[i]
  }
  g.op = nop
  g.lhs = nl
  g.rhs = nr
  g.aux = na
  g.val = nv
  g.grad = ng
  g.cap = ncap
}

fn ad_push(g: &mut GradGraph, op: i64, lhs: usize, rhs: usize, aux: f64, v: f64) -> usize {
  ad_reserve(g, g.n + 1)
  let id = g.n
  g.n = id + 1
  let mut fop = g.op.as_flat_mut()
  fop[id] = op
  let mut fl = g.lhs.as_flat_mut()
  fl[id] = lhs
  let mut fr = g.rhs.as_flat_mut()
  fr[id] = rhs
  let mut fa = g.aux.as_flat_mut()
  fa[id] = aux
  let mut fv = g.val.as_flat_mut()
  fv[id] = v
  let mut fg = g.grad.as_flat_mut()
  fg[id] = 0.0
  id
}

pub fn ad_var(g: &mut GradGraph, v: f64) -> usize {
  ad_push(g, AD_OP_VAR, AD_NO_NODE, AD_NO_NODE, 0.0, v)
}

pub fn ad_const(g: &mut GradGraph, v: f64) -> usize {
  ad_push(g, AD_OP_CONST, AD_NO_NODE, AD_NO_NODE, 0.0, v)
}

pub fn ad_add(g: &mut GradGraph, a: usize, b: usize) -> usize {
  if a >= g.n || b >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let v = vf[a] + vf[b]
  ad_push(g, AD_OP_ADD, a, b, 0.0, v)
}

pub fn ad_sub(g: &mut GradGraph, a: usize, b: usize) -> usize {
  if a >= g.n || b >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let v = vf[a] - vf[b]
  ad_push(g, AD_OP_SUB, a, b, 0.0, v)
}

pub fn ad_mul(g: &mut GradGraph, a: usize, b: usize) -> usize {
  if a >= g.n || b >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let v = vf[a] * vf[b]
  ad_push(g, AD_OP_MUL, a, b, 0.0, v)
}

pub fn ad_div(g: &mut GradGraph, a: usize, b: usize) -> usize {
  if a >= g.n || b >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let vb = vf[b]
  if vb == 0.0 {
    g.err = AD_ERR_DIV_ZERO
    return AD_NO_NODE
  }
  let va = vf[a]
  ad_push(g, AD_OP_DIV, a, b, 0.0, va / vb)
}

pub fn ad_neg(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  ad_push(g, AD_OP_NEG, a, AD_NO_NODE, 0.0, -va)
}

pub fn ad_sin(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  ad_push(g, AD_OP_SIN, a, AD_NO_NODE, 0.0, sin(va))
}

pub fn ad_cos(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  ad_push(g, AD_OP_COS, a, AD_NO_NODE, 0.0, cos(va))
}

pub fn ad_exp(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  ad_push(g, AD_OP_EXP, a, AD_NO_NODE, 0.0, exp(va))
}

pub fn ad_log(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  if va <= 0.0 {
    g.err = AD_ERR_DOMAIN
    return AD_NO_NODE
  }
  ad_push(g, AD_OP_LOG, a, AD_NO_NODE, 0.0, log(va))
}

pub fn ad_sqrt(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  if va < 0.0 {
    g.err = AD_ERR_DOMAIN
    return AD_NO_NODE
  }
  ad_push(g, AD_OP_SQRT, a, AD_NO_NODE, 0.0, sqrt(va))
}

pub fn ad_pow(g: &mut GradGraph, a: usize, p: f64) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  let v = if p == 0.0 {
    1.0
  } else if p == 1.0 {
    va
  } else if p == 2.0 {
    va * va
  } else if p == 3.0 {
    va * va * va
  } else {
    if va <= 0.0 {
      g.err = AD_ERR_DOMAIN
      return AD_NO_NODE
    }
    pow(va, p)
  }
  ad_push(g, AD_OP_POW, a, AD_NO_NODE, p, v)
}

pub fn ad_relu(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  let v = if va > 0.0 { va } else { 0.0 }
  ad_push(g, AD_OP_RELU, a, AD_NO_NODE, 0.0, v)
}

pub fn ad_tanh(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  ad_push(g, AD_OP_TANH, a, AD_NO_NODE, 0.0, tanh(va))
}

pub fn ad_sigmoid(g: &mut GradGraph, a: usize) -> usize {
  if a >= g.n {
    g.err = AD_ERR_INVALID_NODE
    return AD_NO_NODE
  }
  let vf = g.val.as_flat()
  let va = vf[a]
  let s = 1.0 / (1.0 + exp(-va))
  ad_push(g, AD_OP_SIGMOID, a, AD_NO_NODE, 0.0, s)
}

// Single O(N) reverse-mode sweep computing exact partial derivatives
// d(val[root]) / d(val[i]) for every node i <= root.
pub fn ad_backward(g: &mut GradGraph, root: usize) -> bool {
  if g.err != AD_OK || root >= g.n {
    if g.err == AD_OK {
      g.err = AD_ERR_INVALID_NODE
    }
    return false
  }
  ad_zero_grad(g)
  let mut gm0 = g.grad.as_flat_mut()
  gm0[root] = 1.0

  let mut idx = root + 1
  while idx > 0 {
    idx -= 1
    let gf = g.grad.as_flat()
    let g_out = gf[idx]
    if g_out == 0.0 {
      continue
    }
    let op_f = g.op.as_flat()
    let lhs_f = g.lhs.as_flat()
    let rhs_f = g.rhs.as_flat()
    let aux_f = g.aux.as_flat()
    let val_f = g.val.as_flat()
    let op = op_f[idx]
    let a = lhs_f[idx]
    let b = rhs_f[idx]
    let aux = aux_f[idx]
    let vi = val_f[idx]

    if op == AD_OP_ADD {
      if a < g.n && b < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out
        gm[b] = gm[b] + g_out
      }
    } else if op == AD_OP_SUB {
      if a < g.n && b < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out
        gm[b] = gm[b] - g_out
      }
    } else if op == AD_OP_MUL {
      if a < g.n && b < g.n {
        let va = val_f[a]
        let vb = val_f[b]
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * vb
        gm[b] = gm[b] + g_out * va
      }
    } else if op == AD_OP_DIV {
      if a < g.n && b < g.n {
        let va = val_f[a]
        let vb = val_f[b]
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out / vb
        gm[b] = gm[b] - g_out * va / (vb * vb)
      }
    } else if op == AD_OP_NEG {
      if a < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] - g_out
      }
    } else if op == AD_OP_SIN {
      if a < g.n {
        let va = val_f[a]
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * cos(va)
      }
    } else if op == AD_OP_COS {
      if a < g.n {
        let va = val_f[a]
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] - g_out * sin(va)
      }
    } else if op == AD_OP_EXP {
      if a < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * vi
      }
    } else if op == AD_OP_LOG {
      if a < g.n {
        let va = val_f[a]
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out / va
      }
    } else if op == AD_OP_SQRT {
      if a < g.n {
        if vi <= 0.0 {
          g.err = AD_ERR_DOMAIN
          return false
        }
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * (0.5 / vi)
      }
    } else if op == AD_OP_POW {
      if a < g.n {
        let va = val_f[a]
        let deriv = if aux == 0.0 {
          0.0
        } else if aux == 1.0 {
          1.0
        } else if aux == 2.0 {
          2.0 * va
        } else if aux == 3.0 {
          3.0 * va * va
        } else {
          aux * pow(va, aux - 1.0)
        }
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * deriv
      }
    } else if op == AD_OP_RELU {
      if a < g.n {
        let va = val_f[a]
        if va > 0.0 {
          let mut gm = g.grad.as_flat_mut()
          gm[a] = gm[a] + g_out
        }
      }
    } else if op == AD_OP_TANH {
      if a < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * (1.0 - vi * vi)
      }
    } else if op == AD_OP_SIGMOID {
      if a < g.n {
        let mut gm = g.grad.as_flat_mut()
        gm[a] = gm[a] + g_out * vi * (1.0 - vi)
      }
    }
  }
  true
}

pub fn ad_val(g: &GradGraph, id: usize) -> f64 {
  if id >= g.n {
    return 0.0
  }
  let vf = g.val.as_flat()
  vf[id]
}

pub fn ad_grad(g: &GradGraph, id: usize) -> f64 {
  if id >= g.n {
    return 0.0
  }
  let gf = g.grad.as_flat()
  gf[id]
}

pub fn ad_err(g: &GradGraph) -> i64 {
  g.err
}

pub fn ad_is_ok(g: &GradGraph) -> bool {
  g.err == AD_OK
}

pub fn ad_node_count(g: &GradGraph) -> usize {
  g.n
}
