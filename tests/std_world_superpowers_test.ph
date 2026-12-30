// tests/std_world_superpowers_test.ph:
// Standalone pure safe Phase proof suite exercising all 4 world-language std/ modules:
//   1. std/signal.ph (SolidJS/Svelte 5 glitch-free reactive DAG + cycle detection)
//   2. std/sim.ph    (TigerBeetle VOPR/FoundationDB deterministic simulation + faults)
//   3. std/cap.ph    (Austral/Move unforgeable scoped capabilities + linear leases)
//   4. std/ad.ph     (Enzyme precursor Dual forward-mode + GradGraph reverse-mode AD)

use std::signal;
use std::sim;
use std::cap;
use std::ad;

fn abs_f64(x: f64) -> f64 {
  if x < 0.0 { -x } else { x }
}

// ============================================================================
// 1. std/signal.ph tests: diamond glitch-freedom, batching, early cutoff, cycles
// ============================================================================

#test
pub fn test_signal_diamond_and_glitches() -> i32 {
  let mut g = signal_graph_new()

  // Classic diamond: A -> B, A -> C, (B, C) -> D
  let a = signal(&mut g, 3)
  let b = derived_scale(&mut g, a, 2, 1)
  let c = derived_scale(&mut g, a, 3, -1)
  let d = derived(&mut g, SIG_OP_ADD, b, c)

  if get(&g, b) != 7 || get(&g, c) != 8 || get(&g, d) != 15 { return 101 }
  if signal_eval_count(&g, d) != 1u64 { return 102 }

  if !set(&mut g, a, 10) { return 103 }
  if get(&g, b) != 21 || get(&g, c) != 29 || get(&g, d) != 50 { return 104 }
  // Diamond glitch check: D must recompute EXACTLY once (1 -> 2), never twice!
  if signal_eval_count(&g, d) != 2u64 { return 105 }
  if signal_glitches(&g) != 0u64 { return 106 }

  // Deep asymmetric diamond:
  // A (d=0) -> P1 = A + 1 (d=1) -> P2 = P1 * 2 (d=2) -> P3 = P2 + 5 (d=3)
  // J1 = A + P3 (d=4, combines depth 0 and depth 3!)
  // J2 = J1 + P1 (d=5, combines depth 1 and depth 4!)
  let p1 = derived_scale(&mut g, a, 1, 1)
  let p2 = derived_scale(&mut g, p1, 2, 0)
  let p3 = derived_scale(&mut g, p2, 1, 5)
  let j1 = derived(&mut g, SIG_OP_ADD, a, p3)
  let j2 = derived(&mut g, SIG_OP_ADD, j1, p1)

  // Initial for a=10: p1=11, p2=22, p3=27, j1=37, j2=48
  if get(&g, j1) != 37 || get(&g, j2) != 48 { return 107 }
  if signal_topo_depth(&g, j1) != 4 || signal_topo_depth(&g, j2) != 5 { return 108 }

  if !set(&mut g, a, 4) { return 109 }
  // For a=4: p1=5, p2=10, p3=15, j1=19, j2=24
  if get(&g, p1) != 5 || get(&g, p2) != 10 || get(&g, p3) != 15 { return 110 }
  if get(&g, j1) != 19 || get(&g, j2) != 24 { return 111 }
  if signal_eval_count(&g, j1) != 2u64 || signal_eval_count(&g, j2) != 2u64 { return 112 }
  if signal_glitches(&g) != 0u64 { return 113 }

  // No-op equality cutoff: setting same value triggers 0 recomputations.
  if !set(&mut g, a, 4) { return 114 }
  if signal_eval_count(&g, j2) != 2u64 { return 115 }

  // Early-cutoff memoization: clamped value stays 10 when x moves 10 -> 25.
  let x = signal(&mut g, 5)
  let cl = derived_clamp(&mut g, x, 0, 10)
  let scaled_cl = derived_scale(&mut g, cl, 100, 0)
  if get(&g, scaled_cl) != 500 || signal_eval_count(&g, scaled_cl) != 1u64 { return 116 }

  if !set(&mut g, x, 10) { return 117 }
  if get(&g, scaled_cl) != 1000 || signal_eval_count(&g, scaled_cl) != 2u64 { return 118 }
  let j2_before_x = signal_eval_count(&g, j2)

  if !set(&mut g, x, 25) { return 119 }
  // cl re-evaluated (3) and stayed 10 -> scaled_cl MUST NOT re-evaluate (stays 2)!
  if signal_eval_count(&g, cl) != 3u64 { return 120 }
  if signal_eval_count(&g, scaled_cl) != 2u64 { return 121 }
  // Unrelated branch j2 must be untouched!
  if signal_eval_count(&g, j2) != j2_before_x { return 122 }

  // Atomic multi-source batch: 2 sources change -> 1 downstream eval!
  let s1 = signal(&mut g, 1)
  let s2 = signal(&mut g, 2)
  let sum12 = derived(&mut g, SIG_OP_ADD, s1, s2)
  if get(&g, sum12) != 3 || signal_eval_count(&g, sum12) != 1u64 { return 123 }

  signal_batch_begin(&mut g)
  if !set(&mut g, s1, 100) { return 124 }
  if !set(&mut g, s2, 200) { return 125 }
  if signal_eval_count(&g, sum12) != 1u64 { return 126 }
  if !signal_batch_end(&mut g) { return 127 }
  if get(&g, sum12) != 300 || signal_eval_count(&g, sum12) != 2u64 { return 128 }

  // Select + linear2 check
  let gt = derived(&mut g, SIG_OP_GT, s2, s1)
  let lin_node = derived_linear2(&mut g, s1, 2, s2, 3, 5)
  let sel = derived_select(&mut g, gt, lin_node, sum12)
  if get(&g, sel) != 805 { return 129 }

  // Fail-closed cycle detection:
  // 1) Self-loop on p1: p1 = p1 + a
  if signal_rewire(&mut g, p1, SIG_OP_ADD, p1, a) { return 130 }
  if signal_last_error(&g) != SIG_ERR_CYCLE { return 131 }
  // 2) Indirect 3-hop cycle: p1 -> p2 -> p3, try rewiring p1 to depend on p3!
  if signal_rewire(&mut g, p1, SIG_OP_ADD, p3, a) { return 132 }
  if signal_last_error(&g) != SIG_ERR_CYCLE { return 133 }
  // Graph must remain uncorrupted after rejected cycles.
  if get(&g, p1) != 5 || get(&g, j2) != 24 { return 134 }
  if !signal_validate_dag(&mut g) { return 135 }

  // Valid dynamic rewire: p2 = p1 * a (no cycle), propagates to p3, j1, j2.
  if !signal_rewire(&mut g, p2, SIG_OP_MUL, p1, a) { return 136 }
  // a=4, p1=5 -> p2=20, p3=25, j1=29, j2=34
  if get(&g, p2) != 20 || get(&g, p3) != 25 || get(&g, j1) != 29 || get(&g, j2) != 34 { return 137 }

  // Fail-closed: set() on derived node, invalid node, missing binary parent, and division by zero.
  if set(&mut g, p1, 99) { return 138 }
  if signal_last_error(&g) != SIG_ERR_NOT_SOURCE { return 139 }
  if set(&mut g, 9999, 1) { return 140 }
  if signal_last_error(&g) != SIG_ERR_INVALID_NODE { return 141 }
  if derived_unary(&mut g, SIG_OP_ADD, a) != SIG_NO_PARENT { return 146 }
  if signal_last_error(&g) != SIG_ERR_INVALID_NODE { return 147 }
  let z = signal(&mut g, 0)
  let bad_div = derived(&mut g, SIG_OP_DIV, a, z)
  if bad_div != SIG_NO_PARENT || signal_last_error(&g) != SIG_ERR_DIV_ZERO { return 142 }

  // Runtime division by zero during propagation fails closed.
  let denom = signal(&mut g, 2)
  let quot = derived(&mut g, SIG_OP_DIV, a, denom)
  if get(&g, quot) != 2 { return 143 }
  if set(&mut g, denom, 0) { return 144 }
  if signal_last_error(&g) != SIG_ERR_DIV_ZERO { return 145 }

  0
}

// ============================================================================
// 2. std/sim.ph tests: SplitMix64, replay determinism, divergent seeds, faults
// ============================================================================

fn run_sim_workload(seed: u64, faults: SimFaults) -> SimLoop {
  let mut sim = sim_loop_new(seed, 5, faults)
  for round in 0..80 {
    let src = (round % 5) as usize
    let dst = ((round * 3 + 1) % 5) as usize
    let payload = ((round as u64) * 10007u64) ^ 0x55aa1234u64
    let _ = sim_send(&mut sim, src, dst, payload, 5u64)
    if round % 8 == 0 {
      let _ = sim_schedule_timer(&mut sim, src, 7u64, (round as u64) + 900u64)
    }
    if round % 4 == 3 {
      let _ = sim_step(&mut sim)
    }
  }
  let _ = sim_run_until(&mut sim, 100000u64, 10000)
  sim
}

#test
pub fn test_sim_vopr_determinism_and_faults() -> i32 {
  // Exact SplitMix64 reference vector for seed 0 (Steele et al. 2014):
  // next(0) = 0xe220a8397b1dcdaf = 16294208416658607535
  let mut r0 = sim_rng_new(0u64)
  let v0 = sim_rng_next_u64(&mut r0)
  if v0 != 0xe220a8397b1dcdafu64 { return 201 }

  // Identical seed replay must produce bit-identical execution hash & fault counters.
  let f1 = sim_faults_new(1500u64, 2500u64, 20u64, 3000u64, 15u64, 800u64, 12u64)
  let f2 = sim_faults_new(1500u64, 2500u64, 20u64, 3000u64, 15u64, 800u64, 12u64)
  let s1 = run_sim_workload(0x5eed12345678u64, f1)
  let s2 = run_sim_workload(0x5eed12345678u64, f2)

  if sim_last_error(&s1) != SIM_OK || sim_last_error(&s2) != SIM_OK { return 202 }
  if sim_exec_hash(&s1) != sim_exec_hash(&s2) { return 203 }
  if s1.faults.delivered != s2.faults.delivered { return 204 }
  if s1.faults.dropped != s2.faults.dropped { return 205 }
  if s1.faults.delayed != s2.faults.delayed { return 206 }
  if s1.faults.reordered != s2.faults.reordered { return 207 }
  if s1.faults.crashed != s2.faults.crashed { return 208 }
  if s1.faults.dropped_while_down != s2.faults.dropped_while_down { return 209 }
  if s1.out_of_order_deliveries != s2.out_of_order_deliveries { return 210 }
  for node in 0..5 {
    if sim_node_hash(&s1, node) != sim_node_hash(&s2, node) { return 211 }
    if sim_node_recv_count(&s1, node) != sim_node_recv_count(&s2, node) { return 212 }
  }
  // Ensure faults actually fired on this seed.
  if s1.faults.delivered == 0u64 || s1.faults.dropped == 0u64 { return 213 }
  if s1.faults.delayed == 0u64 || s1.faults.reordered == 0u64 || s1.faults.crashed == 0u64 { return 214 }

  // Different seeds must produce divergent hashes and fault outcomes.
  let sa = run_sim_workload(101u64, sim_faults_new(1500u64, 2500u64, 20u64, 3000u64, 15u64, 800u64, 12u64))
  let sb = run_sim_workload(202u64, sim_faults_new(1500u64, 2500u64, 20u64, 3000u64, 15u64, 800u64, 12u64))
  let sc = run_sim_workload(303u64, sim_faults_new(1500u64, 2500u64, 20u64, 3000u64, 15u64, 800u64, 12u64))
  if sim_exec_hash(&sa) == sim_exec_hash(&sb) { return 215 }
  if sim_exec_hash(&sb) == sim_exec_hash(&sc) { return 216 }
  if sim_exec_hash(&sa) == sim_exec_hash(&sc) { return 217 }

  // Explicit reordering proof: send 30 messages on one link with reorder jitter.
  let freo = sim_faults_new(0u64, 0u64, 0u64, 6000u64, 25u64, 0u64, 0u64)
  let mut sreo = sim_loop_new(777u64, 2, freo)
  for k in 0..30 {
    let _ = sim_send(&mut sreo, 0, 1, (k as u64) + 1u64, 5u64)
  }
  let _ = sim_run_until(&mut sreo, 1000u64, 500)
  if sreo.faults.delivered != 30u64 { return 218 }
  if sreo.out_of_order_deliveries == 0u64 { return 219 }

  // Explicit crash & recovery proof.
  let mut scrash = sim_loop_new(999u64, 2, sim_faults_none())
  if !sim_crash_node(&mut scrash, 1, 10u64) { return 220 }
  let _ = sim_send(&mut scrash, 0, 1, 111u64, 3u64)
  let _ = sim_send(&mut scrash, 0, 1, 222u64, 15u64)
  let _ = sim_run_until(&mut scrash, 100u64, 100)
  if scrash.faults.crashed != 1u64 { return 221 }
  if scrash.faults.dropped_while_down != 1u64 { return 222 }
  if scrash.faults.delivered != 1u64 { return 223 }
  if sim_node_recv_count(&scrash, 1) != 1u64 { return 224 }
  if sim_node_is_down(&scrash, 1) { return 225 }

  // Fail-closed edge cases: backwards clock, invalid faults, invalid node ID.
  let mut clk = sim_clock_new(50u64)
  if sim_clock_advance(&mut clk, 49u64) { return 226 }
  if sim_clock_now(&clk) != 50u64 { return 227 }

  let bad_f = sim_faults_new(10001u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64)
  let mut bad_sim = sim_loop_new(1u64, 2, bad_f)
  if sim_last_error(&bad_sim) != SIM_ERR_INVALID_FAULTS { return 228 }
  if sim_send(&mut bad_sim, 0, 1, 1u64, 1u64) != SIM_ERR_INVALID_FAULTS { return 229 }

  let mut ok_sim = sim_loop_new(1u64, 2, sim_faults_none())
  if sim_send(&mut ok_sim, 0, 9, 1u64, 1u64) != SIM_ERR_INVALID_NODE { return 230 }

  0
}

// ============================================================================
// 3. std/cap.ph tests: unforgeable tokens, attenuation, revocation, linear leases
// ============================================================================

#test
pub fn test_cap_scopes_and_linear_leases() -> i32 {
  let mut auth = cap_authority_new(0x1337c0deu64)
  let mut other_auth = cap_authority_new(0x99998888u64)

  // FS root and monotonic attenuation.
  let ws = cap_mint_fs_root(&mut auth, "/app/workspace", CAP_PERM_READ | CAP_PERM_WRITE)
  if ws.err != CAP_OK { return 301 }
  let docs = cap_attenuate_fs(&mut auth, &ws, "/app/workspace/docs", CAP_PERM_READ)
  if docs.err != CAP_OK { return 302 }

  // Allowed access.
  if cap_fs_check(&auth, &docs, "/app/workspace/docs/guide.md", CAP_PERM_READ) != CAP_OK { return 303 }
  if cap_fs_check(&auth, &docs, "/app/workspace/docs", CAP_PERM_READ) != CAP_OK { return 304 }

  // Permission escalation blocked.
  if cap_fs_check(&auth, &docs, "/app/workspace/docs/guide.md", CAP_PERM_WRITE) != CAP_ERR_ESCALATION { return 305 }
  let esc_fs = cap_attenuate_fs(&mut auth, &docs, "/app/workspace/docs/sub", CAP_PERM_READ | CAP_PERM_WRITE)
  if esc_fs.err != CAP_ERR_ESCALATION { return 306 }

  // Scope escape, prefix-confusion, and path-traversal attacks blocked.
  if cap_fs_check(&auth, &docs, "/app/workspace/docs_evil/secret", CAP_PERM_READ) != CAP_ERR_SCOPE_DENIED { return 307 }
  if cap_fs_check(&auth, &docs, "/app/workspace/docs/../secret", CAP_PERM_READ) != CAP_ERR_INVALID_PATH { return 308 }
  if cap_fs_check(&auth, &docs, "relative/path", CAP_PERM_READ) != CAP_ERR_INVALID_PATH { return 309 }
  let widen_fs = cap_attenuate_fs(&mut auth, &docs, "/app/workspace", CAP_PERM_READ)
  if widen_fs.err != CAP_ERR_SCOPE_DENIED { return 310 }

  // Forged token, tampered permissions, and cross-authority token attacks blocked.
  let fake_tok = CapToken(999u64, CAP_KIND_FS, CAP_PERM_FS_ALL, 12345u64, 67890u64)
  if cap_verify_token(&auth, &fake_tok) != CAP_ERR_FORGED { return 311 }
  let tampered_tok = CapToken(docs.tok.id, docs.tok.kind, CAP_PERM_READ | CAP_PERM_WRITE, docs.tok.scope_hash, docs.tok.tag)
  if cap_verify_token(&auth, &tampered_tok) != CAP_ERR_FORGED { return 312 }
  let foreign_ws = cap_mint_fs_root(&mut other_auth, "/app/workspace", CAP_PERM_READ)
  if cap_fs_check(&auth, &foreign_ws, "/app/workspace/a", CAP_PERM_READ) != CAP_ERR_FORGED { return 313 }

  // NetScope wildcard subdomain + port range attenuation & attacks.
  let net_root = cap_mint_net_root(&mut auth, "*.example.com", 443, 8443, CAP_PERM_CONNECT)
  if net_root.err != CAP_OK { return 314 }
  let net_api = cap_attenuate_net(&mut auth, &net_root, "api.example.com", 443, 443, CAP_PERM_CONNECT)
  if net_api.err != CAP_OK { return 315 }
  if cap_net_check(&auth, &net_api, "api.example.com", 443, CAP_PERM_CONNECT) != CAP_OK { return 316 }
  if cap_net_check(&auth, &net_api, "api.example.com", 8443, CAP_PERM_CONNECT) != CAP_ERR_SCOPE_DENIED { return 317 }
  if cap_net_check(&auth, &net_root, "badexample.com", 443, CAP_PERM_CONNECT) != CAP_ERR_SCOPE_DENIED { return 318 }
  if cap_net_check(&auth, &net_root, "a..example.com", 443, CAP_PERM_CONNECT) != CAP_ERR_SCOPE_DENIED { return 339 }
  if cap_net_check(&auth, &net_api, "api.example.com", 443, CAP_PERM_LISTEN) != CAP_ERR_ESCALATION { return 319 }
  let bad_net = cap_attenuate_net(&mut auth, &net_api, "api.example.com", 80, 443, CAP_PERM_CONNECT)
  if bad_net.err != CAP_ERR_SCOPE_DENIED { return 320 }

  // LinearLease tracking: unconsumed audit, exact once consume, double-use, copied-lease defense, forged lease.
  if cap_audit_all_closed(&auth) != CAP_OK { return 321 }
  let mut lease1 = cap_acquire_lease(&mut auth, &docs.tok, 42u64)
  if lease1.err != CAP_OK || !cap_lease_is_active(&auth, &lease1) { return 322 }
  if cap_active_lease_count(&auth) != 1 { return 323 }
  // Audit MUST fail closed while lease1 is unconsumed!
  if cap_audit_all_closed(&auth) != CAP_ERR_UNCONSUMED { return 324 }

  // Simulate an attacker cloning the LinearLease value before consumption.
  let mut lease1_clone = LinearLease(lease1.tok, lease1.resource_id, false, CAP_OK)
  if cap_lease_consume(&mut auth, &mut lease1) != CAP_OK { return 325 }
  if cap_active_lease_count(&auth) != 0 || cap_audit_all_closed(&auth) != CAP_OK { return 326 }
  // Double-use on same lease AND on pre-consume clone MUST both fail closed!
  if cap_lease_consume(&mut auth, &mut lease1) != CAP_ERR_DOUBLE_USE { return 327 }
  if cap_lease_consume(&mut auth, &mut lease1_clone) != CAP_ERR_DOUBLE_USE { return 328 }

  // Explicit release + double-release + forged lease checks.
  let mut lease2 = cap_acquire_lease(&mut auth, &net_api.tok, 99u64)
  if lease2.err != CAP_OK { return 329 }
  if cap_lease_release(&mut auth, &mut lease2) != CAP_OK { return 330 }
  if cap_lease_release(&mut auth, &mut lease2) != CAP_ERR_DOUBLE_USE { return 331 }
  let mut fake_lease = LinearLease(CapToken(777u64, CAP_KIND_LEASE, CAP_PERM_READ, 1u64, 2u64), 77u64, false, CAP_OK)
  if cap_lease_consume(&mut auth, &mut fake_lease) != CAP_ERR_FORGED { return 332 }

  // Cascading revocation: revoking ws invalidates ws, docs, AND an active lease on docs.
  let mut lease3 = cap_acquire_lease(&mut auth, &docs.tok, 555u64)
  if lease3.err != CAP_OK { return 333 }
  if cap_revoke(&mut auth, &ws.tok) != CAP_OK { return 334 }
  if cap_fs_check(&auth, &ws, "/app/workspace/a", CAP_PERM_READ) != CAP_ERR_REVOKED { return 335 }
  if cap_fs_check(&auth, &docs, "/app/workspace/docs/a", CAP_PERM_READ) != CAP_ERR_REVOKED { return 336 }
  if cap_lease_consume(&mut auth, &mut lease3) != CAP_ERR_REVOKED { return 337 }
  if cap_audit_all_closed(&auth) != CAP_OK { return 338 }

  0
}

// ============================================================================
// 4. std/ad.ph tests: Dual forward-mode + GradGraph MLP loss + 2-link IK
// ============================================================================

fn eval_dual_composite(x: Dual) -> Dual {
  // Exercises all 9 required Dual ops: add, sub, mul, div, sin, cos, exp, pow, relu.
  let c13 = dual_const(1.3)
  let c02 = dual_const(0.2)
  let c04 = dual_const(0.4)
  let c01 = dual_const(0.1)
  let c05 = dual_const(0.5)
  let c07 = dual_const(0.7)
  let c20 = dual_const(2.0)
  let c03 = dual_const(0.3)

  let s = dual_sin(dual_add(dual_mul(x, c13), c02))
  let e = dual_exp(dual_mul(x, c04))
  let r = dual_relu(dual_sub(x, c01))
  let p = dual_pow(dual_add(r, c05), 2.5)
  let num = dual_add(dual_mul(s, e), p)
  let den = dual_add(dual_cos(dual_mul(x, c07)), c20)
  dual_sub(dual_div(num, den), dual_mul(c03, x))
}

fn eval_scalar_composite(x: f64) -> f64 {
  let r = if x - 0.1 > 0.0 { x - 0.1 } else { 0.0 }
  let num = sin(x * 1.3 + 0.2) * exp(x * 0.4) + pow(r + 0.5, 2.5)
  let den = cos(x * 0.7) + 2.0
  num / den - 0.3 * x
}

// 2-layer MLP: 2 -> 4 (tanh) -> 3 (relu) -> 1 (linear), MSE over 2 samples + L2 reg.
// Total parameters: 8 + 4 + 12 + 3 + 3 + 1 = 31 trainable weights/biases.
fn build_mlp_loss_graph(g: &mut GradGraph, params: &[f64]) -> usize {
  ad_clear(g)
  // Register all 31 parameter variables at node indices 0..31.
  for i in 0..31 {
    let _ = ad_var(g, params[i])
  }

  let half = ad_const(g, 0.5)
  let reg_c = ad_const(g, 0.01)

  // Sample 0: x = (0.8, -0.5), target = 1.25
  // Sample 1: x = (-0.6, 0.9), target = -0.95
  let mut total_loss = ad_const(g, 0.0)
  for sample in 0..2 {
    let x0 = ad_const(g, if sample == 0 { 0.8 } else { -0.6 })
    let x1 = ad_const(g, if sample == 0 { -0.5 } else { 0.9 })
    let y_tgt = ad_const(g, if sample == 0 { 1.25 } else { -0.95 })

    // Layer 1: 4 hidden tanh units (W1 at 0..8, b1 at 8..12)
    let mut h1 = tensor<usize>[4](0)
    for j in 0..4 {
      let w0 = j * 2
      let w1 = j * 2 + 1
      let bj = 8 + j
      let t0 = ad_mul(g, w0, x0)
      let t1 = ad_mul(g, w1, x1)
      let z = ad_add(g, ad_add(g, t0, t1), bj)
      h1[j] = ad_tanh(g, z)
    }

    // Layer 2: 3 hidden ReLU units (W2 at 12..24, b2 at 24..27)
    let mut h2 = tensor<usize>[3](0)
    for k in 0..3 {
      let mut acc = 24 + k
      for j in 0..4 {
        let wkj = 12 + k * 4 + j
        acc = ad_add(g, acc, ad_mul(g, wkj, h1[j]))
      }
      h2[k] = ad_relu(g, acc)
    }

    // Layer 3: 1 linear output (W3 at 27..30, b3 at 30)
    let mut out = 30
    for k in 0..3 {
      out = ad_add(g, out, ad_mul(g, 27 + k, h2[k]))
    }

    let diff = ad_sub(g, out, y_tgt)
    let sq = ad_pow(g, diff, 2.0)
    total_loss = ad_add(g, total_loss, ad_mul(g, half, sq))
  }

  // L2 regularization across all 31 parameters
  let mut l2 = ad_const(g, 0.0)
  for i in 0..31 {
    l2 = ad_add(g, l2, ad_pow(g, i, 2.0))
  }
  ad_add(g, total_loss, ad_mul(g, reg_c, l2))
}

fn eval_mlp_loss_scalar(params: &[f64]) -> f64 {
  let mut g = ad_graph_new(256)
  let root = build_mlp_loss_graph(&mut g, params)
  ad_val(&g, root)
}

// 2-link planar robotics arm inverse kinematics objective:
// x_ee = L1 * cos(t1) + L2 * cos(t1 + t2)
// y_ee = L1 * sin(t1) + L2 * sin(t1 + t2)
// J = 0.5 * ((x_ee - xt)^2 + (y_ee - yt)^2) + reg * (t1^2 + t2^2)
fn build_ik_graph(
  g: &mut GradGraph,
  t1_val: f64,
  t2_val: f64,
  l1: f64,
  l2: f64,
  xt: f64,
  yt: f64,
  reg: f64,
) -> usize {
  ad_clear(g)
  let t1 = ad_var(g, t1_val)
  let t2 = ad_var(g, t2_val)
  let c_l1 = ad_const(g, l1)
  let c_l2 = ad_const(g, l2)
  let c_xt = ad_const(g, xt)
  let c_yt = ad_const(g, yt)
  let c_half = ad_const(g, 0.5)
  let c_reg = ad_const(g, reg)

  let t12 = ad_add(g, t1, t2)
  let x_ee = ad_add(g, ad_mul(g, c_l1, ad_cos(g, t1)), ad_mul(g, c_l2, ad_cos(g, t12)))
  let y_ee = ad_add(g, ad_mul(g, c_l1, ad_sin(g, t1)), ad_mul(g, c_l2, ad_sin(g, t12)))
  let dx = ad_sub(g, x_ee, c_xt)
  let dy = ad_sub(g, y_ee, c_yt)
  let pos_err = ad_mul(g, c_half, ad_add(g, ad_pow(g, dx, 2.0), ad_pow(g, dy, 2.0)))
  let pen = ad_mul(g, c_reg, ad_add(g, ad_pow(g, t1, 2.0), ad_pow(g, t2, 2.0)))
  ad_add(g, pos_err, pen)
}

fn eval_ik_dual(
  t1: Dual,
  t2: Dual,
  l1: f64,
  l2: f64,
  xt: f64,
  yt: f64,
  reg: f64,
) -> Dual {
  let c_l1 = dual_const(l1)
  let c_l2 = dual_const(l2)
  let c_xt = dual_const(xt)
  let c_yt = dual_const(yt)
  let c_half = dual_const(0.5)
  let c_reg = dual_const(reg)

  let t12 = dual_add(t1, t2)
  let x_ee = dual_add(dual_mul(c_l1, dual_cos(t1)), dual_mul(c_l2, dual_cos(t12)))
  let y_ee = dual_add(dual_mul(c_l1, dual_sin(t1)), dual_mul(c_l2, dual_sin(t12)))
  let dx = dual_sub(x_ee, c_xt)
  let dy = dual_sub(y_ee, c_yt)
  let pos_err = dual_mul(c_half, dual_add(dual_pow(dx, 2.0), dual_pow(dy, 2.0)))
  let pen = dual_mul(c_reg, dual_add(dual_pow(t1, 2.0), dual_pow(t2, 2.0)))
  dual_add(pos_err, pen)
}

fn eval_ik_scalar(t1: f64, t2: f64, l1: f64, l2: f64, xt: f64, yt: f64, reg: f64) -> f64 {
  let x_ee = l1 * cos(t1) + l2 * cos(t1 + t2)
  let y_ee = l1 * sin(t1) + l2 * sin(t1 + t2)
  let dx = x_ee - xt
  let dy = y_ee - yt
  0.5 * (dx * dx + dy * dy) + reg * (t1 * t1 + t2 * t2)
}

#test
pub fn test_ad_dual_mlp_and_ik() -> i32 {
  let h = 0.000001
  let tol = 0.000001

  // 4A. Forward-mode Dual vs central finite differences at active & inactive ReLU points.
  let d_pos = eval_dual_composite(dual_var(0.6))
  let f_pos = eval_scalar_composite(0.6)
  let fd_pos = (eval_scalar_composite(0.6 + h) - eval_scalar_composite(0.6 - h)) / (2.0 * h)
  if abs_f64(d_pos.val - f_pos) > 0.0000000001 { return 401 }
  if abs_f64(d_pos.dot - fd_pos) > tol { return 402 }

  let d_neg = eval_dual_composite(dual_var(-0.4))
  let f_neg = eval_scalar_composite(-0.4)
  let fd_neg = (eval_scalar_composite(-0.4 + h) - eval_scalar_composite(-0.4 - h)) / (2.0 * h)
  if abs_f64(d_neg.val - f_neg) > 0.0000000001 { return 403 }
  if abs_f64(d_neg.dot - fd_neg) > tol { return 404 }

  // 4B. Reverse-mode GradGraph on 31-parameter multi-layer MLP loss.
  let mut params = tensor<f64>[31](0.0)
  // W1 (0..8)
  params[0] = 0.45; params[1] = -0.32; params[2] = -0.28; params[3] = 0.51
  params[4] = 0.61; params[5] = 0.24;  params[6] = -0.39; params[7] = -0.44
  // b1 (8..12)
  params[8] = 0.15; params[9] = -0.10; params[10] = 0.22; params[11] = 0.08
  // W2 (12..24)
  params[12] = 0.35;  params[13] = -0.21; params[14] = 0.42;  params[15] = 0.19
  params[16] = -0.30; params[17] = 0.48;  params[18] = -0.17; params[19] = 0.33
  params[20] = 0.27;  params[21] = 0.31;  params[22] = 0.29;  params[23] = -0.25
  // b2 (24..27): positive biases keep ReLU activations away from the kink at 0.
  params[24] = 0.60; params[25] = 0.55; params[26] = -0.75
  // W3 (27..30) and b3 (30)
  params[27] = 0.40; params[28] = -0.52; params[29] = 0.37; params[30] = 0.12

  let mut g = ad_graph_new(256)
  let root = build_mlp_loss_graph(&mut g, params.as_flat())
  if !ad_is_ok(&g) || !ad_backward(&mut g, root) { return 405 }
  let init_loss = ad_val(&g, root)

  // Verify ALL 31 analytical reverse-mode gradients against central finite differences!
  let mut max_mlp_err = 0.0
  for i in 0..31 {
    let eva = ad_grad(&g, i)
    let orig = params[i]
    params[i] = orig + h
    let lp = eval_mlp_loss_scalar(params.as_flat())
    params[i] = orig - h
    let lm = eval_mlp_loss_scalar(params.as_flat())
    params[i] = orig
    let num = (lp - lm) / (2.0 * h)
    let err = abs_f64(eva - num)
    if err > max_mlp_err { max_mlp_err = err }
    if err > tol {
      return 410 + (i as i32)
    }
  }

  // Verify 40 gradient-descent steps strictly decrease MLP loss by > 50%.
  for step in 0..40 {
    let r = build_mlp_loss_graph(&mut g, params.as_flat())
    if !ad_backward(&mut g, r) { return 450 }
    for i in 0..31 {
      params[i] = params[i] - 0.08 * ad_grad(&g, i)
    }
  }
  let final_loss = eval_mlp_loss_scalar(params.as_flat())
  if !(final_loss < init_loss * 0.5) {
    println("mlp debug: init={init_loss} final={final_loss}")
    return 451
  }

  // 4C. 2-link robotics inverse-kinematics objective (reverse GradGraph + forward Dual + FD).
  let l1 = 1.2
  let l2 = 0.9
  let xt = 1.1
  let yt = 1.3
  let reg = 0.005
  let t1_0 = 0.4
  let t2_0 = 0.7

  let ik_root = build_ik_graph(&mut g, t1_0, t2_0, l1, l2, xt, yt, reg)
  if !ad_is_ok(&g) || !ad_backward(&mut g, ik_root) { return 460 }
  let rev_g1 = ad_grad(&g, 0)
  let rev_g2 = ad_grad(&g, 1)

  let dual_dt1 = eval_ik_dual(dual_var(t1_0), dual_const(t2_0), l1, l2, xt, yt, reg)
  let dual_dt2 = eval_ik_dual(dual_const(t1_0), dual_var(t2_0), l1, l2, xt, yt, reg)
  let fd_g1 = (eval_ik_scalar(t1_0 + h, t2_0, l1, l2, xt, yt, reg) - eval_ik_scalar(t1_0 - h, t2_0, l1, l2, xt, yt, reg)) / (2.0 * h)
  let fd_g2 = (eval_ik_scalar(t1_0, t2_0 + h, l1, l2, xt, yt, reg) - eval_ik_scalar(t1_0, t2_0 - h, l1, l2, xt, yt, reg)) / (2.0 * h)

  if abs_f64(rev_g1 - dual_dt1.dot) > 0.0000000001 { return 461 }
  if abs_f64(rev_g2 - dual_dt2.dot) > 0.0000000001 { return 462 }
  if abs_f64(rev_g1 - fd_g1) > tol { return 463 }
  if abs_f64(rev_g2 - fd_g2) > tol { return 464 }

  // Solve 2-link IK via 250 reverse-mode gradient descent steps (zero reg).
  let mut t1 = 0.2
  let mut t2 = 0.3
  for iter in 0..250 {
    let r = build_ik_graph(&mut g, t1, t2, l1, l2, xt, yt, 0.0)
    if !ad_backward(&mut g, r) { return 465 }
    t1 = t1 - 0.2 * ad_grad(&g, 0)
    t2 = t2 - 0.2 * ad_grad(&g, 1)
  }
  let x_fin = l1 * cos(t1) + l2 * cos(t1 + t2)
  let y_fin = l1 * sin(t1) + l2 * sin(t1 + t2)
  let dist = sqrt((x_fin - xt) * (x_fin - xt) + (y_fin - yt) * (y_fin - yt))
  if dist > 0.0001 {
    println("ik debug: dist={dist} t1={t1} t2={t2}")
    return 466
  }
  let ik_fd_err = if abs_f64(rev_g1 - fd_g1) > abs_f64(rev_g2 - fd_g2) { abs_f64(rev_g1 - fd_g1) } else { abs_f64(rev_g2 - fd_g2) }
  println("  ad metrics: mlp_max_fd_err={max_mlp_err} loss={init_loss}->{final_loss} ik_max_fd_err={ik_fd_err} ik_dist={dist}")

  // 4D. Fail-closed AD edge cases: div-by-zero, log domain, sqrt domain, invalid node.
  ad_clear(&mut g)
  let n1 = ad_var(&mut g, 1.0)
  let n0 = ad_const(&mut g, 0.0)
  let bad_div = ad_div(&mut g, n1, n0)
  if bad_div != AD_NO_NODE || ad_err(&g) != AD_ERR_DIV_ZERO { return 470 }
  if ad_backward(&mut g, n1) { return 471 }

  ad_clear(&mut g)
  let nneg = ad_var(&mut g, -1.0)
  if ad_log(&mut g, nneg) != AD_NO_NODE || ad_err(&g) != AD_ERR_DOMAIN { return 472 }

  ad_clear(&mut g)
  let nneg2 = ad_var(&mut g, -0.5)
  if ad_sqrt(&mut g, nneg2) != AD_NO_NODE || ad_err(&g) != AD_ERR_DOMAIN { return 473 }

  ad_clear(&mut g)
  let nzero = ad_var(&mut g, 0.0)
  let sq0 = ad_sqrt(&mut g, nzero)
  if sq0 == AD_NO_NODE || ad_backward(&mut g, sq0) || ad_err(&g) != AD_ERR_DOMAIN { return 475 }

  ad_clear(&mut g)
  if ad_add(&mut g, 999, 0) != AD_NO_NODE || ad_err(&g) != AD_ERR_INVALID_NODE { return 474 }

  0
}

pub fn main() -> i32 {
  let r1 = test_signal_diamond_and_glitches()
  if r1 != 0 {
    println("FAIL std/signal: code={r1}")
    return r1
  }
  println("PASS std/signal (diamond glitch-free, batching, early-cutoff, fail-closed cycles)")

  let r2 = test_sim_vopr_determinism_and_faults()
  if r2 != 0 {
    println("FAIL std/sim: code={r2}")
    return r2
  }
  println("PASS std/sim (SplitMix64, identical-seed replay hash, divergent seeds, drop/delay/reorder/crash)")

  let r3 = test_cap_scopes_and_linear_leases()
  if r3 != 0 {
    println("FAIL std/cap: code={r3}")
    return r3
  }
  println("PASS std/cap (unforgeable MAC tokens, FsScope/NetScope attenuation, revocation, linear leases)")

  let r4 = test_ad_dual_mlp_and_ik()
  if r4 != 0 {
    println("FAIL std/ad: code={r4}")
    return r4
  }
  println("PASS std/ad (Dual + GradGraph reverse AD <1e-6 vs central FD on 31-param MLP & 2-link IK)")

  println("ALL 4 STD WORLD-SUPERPOWER MODULES VERIFIED")
  0
}
