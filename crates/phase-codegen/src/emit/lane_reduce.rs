//! Float `par reduce(+)` and `par reduce(*)`: one answer, whatever the optimization level or core count.
//!
//! Adding floats in another order changes the last digits, so the order is part of the language:
//!
//! 1. The range is cut into blocks. Their size depends on the length of the range and on the source,
//!    never on the machine (`emit_lane_blocks`).
//! 2. A block goes through its iterations in groups of `LANES`, and iteration `k` of a group adds to
//!    lane `k`. The lanes are then added in halves: lane `j` takes lane `j + 8`, then `j + 4`,
//!    `j + 2`, `j + 1`.
//! 3. Iterations left over after the last full group are added to that, one by one in order. So fewer
//!    than `LANES` of them add up exactly like a plain loop.
//! 4. Blocks are added to the start value from first to last.
//!
//! Lanes do not depend on each other, so they live in vector registers without permission to reorder
//! or fuse anything. `#fast_math` functions keep the relaxed loop.
use super::*;

pub(super) const LANES: u64 = 16;
/// Fewest iterations worth a block of their own when the body is a few operations.
const MIN_BLOCK: u64 = 1024;
const MAX_BLOCKS: u64 = 64;

/// One reduction as both callers see it: the plain loop and the worker that runs on the thread pool.
pub(super) struct LaneLoop<'a> {
    pub op: &'a ReduceOp,
    pub acc_ty: &'a ValType,
    pub var: &'a str,
    pub loop_ty: &'a ValType,
    /// First value of the loop variable, or `None` when the range starts at 0.
    pub base: Option<&'a str>,
    pub body: &'a Block,
    pub line: u32,
}

/// Where one block keeps its running values.
struct LaneSlots {
    /// The type of one number, and of all lanes together.
    ir: String,
    lanes_ir: String,
    op: &'static str,
    /// Adds nothing: `x + -0.0` and `x * 1.0` are `x` for every `x`.
    neutral: &'static str,
    /// What the iterations of the current group gave.
    vals: String,
    lanes: String,
    acc: String,
    /// Iteration within the block, and within the group.
    idx: String,
    k: String,
    user: String,
}

/// One copy of the body.
struct LaneRun<'a> {
    /// Where an iteration goes with its value, and where `break` goes.
    step: &'a str,
    stop: &'a str,
    /// Lengths of slices the loop variable is known to be inside of.
    inside: &'a [String],
}

/// Built-ins that take a few nanoseconds. The size of a block depends on this list, and the size of a
/// block decides the answer, so changing the list changes the last digits of some programs.
const QUICK: [&str; 25] = [
    "sqrt", "sin", "cos", "tan", "atan", "abs", "fabs", "exp", "log", "tanh", "floor", "ceil", "round", "pow",
    "atan2", "min", "max", "relu", "wrapping_add", "wrapping_sub", "wrapping_mul", "bitcast_f32_u32",
    "bitcast_u32_f32", "bitcast_f64_u64", "bitcast_u64_f64",
];

/// Whether an iteration with this in it may be worth a block of its own.
fn takes_a_while(k: &ExprKind) -> bool {
    match k {
        ExprKind::Call { callee, .. } => {
            let ExprKind::Path(p) = &callee.kind else { return true };
            let [name] = p.segments.as_slice() else { return true };
            !QUICK.contains(&name.as_str())
        }
        ExprKind::ParReduce { .. } | ExprKind::Match { .. } => true,
        _ => false,
    }
}

/// Collects the slices every iteration reads or writes at exactly `var`, whatever else it does. Returns
/// `false` once the code after it might be skipped.
fn always_indexed(e: &Expr, var: &str, out: &mut Vec<String>) -> bool {
    let name = |e: &Expr| match &e.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(p.segments[0].clone()),
        _ => None,
    };
    match &e.kind {
        ExprKind::Literal(_) | ExprKind::Path(_) | ExprKind::Unit => true,
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => always_indexed(expr, var, out),
        ExprKind::FieldAccess { target, .. } => always_indexed(target, var, out),
        ExprKind::Binary { op: BinOp::AndAnd | BinOp::OrOr, lhs, .. } => {
            always_indexed(lhs, var, out);
            false
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            always_indexed(lhs, var, out) && always_indexed(rhs, var, out)
        }
        ExprKind::Index { target, indices } => {
            if !always_indexed(target, var, out) || !indices.iter().all(|i| always_indexed(i, var, out)) {
                return false;
            }
            if let ([i], Some(slice)) = (indices.as_slice(), name(target)) {
                if name(i).as_deref() == Some(var) && !out.contains(&slice) {
                    out.push(slice);
                }
            }
            true
        }
        ExprKind::Call { args, .. } => args.iter().all(|a| always_indexed(&a.value, var, out)),
        ExprKind::If { cond, .. } => {
            always_indexed(cond, var, out);
            false
        }
        _ => false,
    }
}

impl FnEmitter<'_> {
    pub(super) fn reduces_in_lanes(&self, op: &ReduceOp, acc_ty: &ValType) -> bool {
        !self.in_fast_math
            && matches!(acc_ty, ValType::Float(32 | 64))
            && matches!(op, ReduceOp::Add | ReduceOp::Mul)
    }

    /// Block size and number of blocks for `total` iterations.
    pub(super) fn emit_lane_blocks(&mut self, total: &str, body: &Block) -> (String, String) {
        let uty = self.usize_ir();
        let tiles = self.fn_loop_hints.tile_chunks.map(|t| t as u64).filter(|t| *t > 0);
        let heavy = tiles.is_some() || Self::block_has_loop_or(body, takes_a_while);
        let (max_blocks, min_block) = (tiles.unwrap_or(MAX_BLOCKS), if heavy { 1 } else { MIN_BLOCK });
        let up = self.next_reg("lb_up");
        self.emit_line(format!("{up} = add {uty} {total}, {}", max_blocks - 1));
        let even = self.next_reg("lb_even");
        self.emit_line(format!("{even} = udiv {uty} {up}, {max_blocks}"));
        let small = self.next_reg("lb_small");
        self.emit_line(format!("{small} = icmp ult {uty} {even}, {min_block}"));
        let size = self.next_reg("lb_size");
        self.emit_line(format!("{size} = select i1 {small}, {uty} {min_block}, {uty} {even}"));
        let up2 = self.next_reg("lb_up");
        self.emit_line(format!("{up2} = add {uty} {total}, {size}"));
        let up3 = self.next_reg("lb_up");
        self.emit_line(format!("{up3} = sub {uty} {up2}, 1"));
        let count = self.next_reg("lb_count");
        self.emit_line(format!("{count} = udiv {uty} {up3}, {size}"));
        (size, count)
    }

    /// Reduces iterations `from..to` of one block and returns the register with its value.
    pub(super) fn emit_lane_block(
        &mut self,
        l: &LaneLoop,
        from: &str,
        to: &str,
    ) -> Result<String, CodegenError> {
        let uty = self.usize_ir();
        let mut changed = HashSet::new();
        WuffsBceState::collect_block_mutated_vars_no_index(l.body, &mut changed);
        for name in &changed {
            self.invalidate_proven_bounds_for_var(name);
        }
        let s = self.emit_lane_slots(l, from);
        // With optimization on, leftovers get a loop of their own that skips the group. That emits the
        // body twice, so nested loops, which could double it again and again, keep to one loop.
        let split = self.mod_emit.opt_level >= 2
            && !Self::block_has_loop_or(l.body, |k| {
                matches!(k, ExprKind::ParReduce { .. } | ExprKind::Match { .. } | ExprKind::Closure { .. })
            });
        let (inside, groups_to) =
            if split { self.emit_checked_end(l, from, to)? } else { (Vec::new(), to.to_string()) };
        let (group, body) = (self.next_bb("lane_group"), self.next_bb("lane_body"));
        let (step, full) = (self.next_bb("lane_step"), self.next_bb("lane_full"));
        let (rest, finish) = (self.next_bb("lane_rest"), self.next_bb("lane_finish"));
        let done = self.next_bb("lane_done");

        self.emit_line(format!("br label %{group}"));
        self.start_bb(&group);
        self.emit_line(format!("store {uty} 0, ptr {}", s.k));
        let cur = self.next_reg("lane_i");
        self.emit_line(format!("{cur} = load {uty}, ptr {}", s.idx));
        let left = self.next_reg("lane_left");
        self.emit_line(format!("{left} = sub {uty} {groups_to}, {cur}"));
        let whole = self.next_reg("lane_whole");
        self.emit_line(format!("{whole} = icmp uge {uty} {left}, {LANES}"));
        let count = if split {
            self.emit_line(format!("br i1 {whole}, label %{body}, label %{rest}"));
            LANES.to_string()
        } else {
            let count = self.next_reg("lane_count");
            self.emit_line(format!("{count} = select i1 {whole}, {uty} {LANES}, {uty} {left}"));
            let none = self.next_reg("lane_none");
            self.emit_line(format!("{none} = icmp eq {uty} {left}, 0"));
            self.emit_line(format!("br i1 {none}, label %{finish}, label %{body}"));
            count
        };

        self.start_bb(&body);
        let v = self.emit_lane_iteration(l, &s, to, LaneRun { step: &step, stop: &finish, inside: &inside })?;
        let k = self.next_reg("lane_kv");
        self.emit_line(format!("{k} = load {uty}, ptr {}", s.k));
        let p = self.lane_ptr(&s, &k);
        self.emit_line(format!("store {} {v}, ptr {p}", s.ir));
        self.emit_slot_increment(&s.idx);
        let k = self.emit_slot_increment(&s.k);
        let more = self.next_reg("lane_more");
        self.emit_line(format!("{more} = icmp ult {uty} {k}, {count}"));
        let hint = if split { self.mod_emit.lane_group_loop_md() } else { String::new() };
        self.emit_line(format!("br i1 {more}, label %{body}, label %{full}{hint}"));

        self.start_bb(&full);
        if !split {
            let add = self.next_bb("lane_add");
            self.emit_line(format!("br i1 {whole}, label %{add}, label %{finish}"));
            self.start_bb(&add);
        }
        let (vals, lanes) = (self.next_reg("lane_vals"), self.next_reg("lane_old"));
        self.emit_line(format!("{vals} = load {}, ptr {}, align 64", s.lanes_ir, s.vals));
        self.emit_line(format!("{lanes} = load {}, ptr {}, align 64", s.lanes_ir, s.lanes));
        let sum = self.next_reg("lane_new");
        self.emit_line(format!("{sum} = {} {} {lanes}, {vals}", s.op, s.lanes_ir));
        self.emit_line(format!("store {} {sum}, ptr {}, align 64", s.lanes_ir, s.lanes));
        self.emit_line(format!("br label %{group}"));

        self.start_bb(&rest);
        if split {
            let (fold, one) = (self.next_bb("lane_fold"), self.next_bb("lane_one"));
            let (one_body, one_step) = (self.next_bb("lane_obody"), self.next_bb("lane_ostep"));
            let short = self.next_reg("lane_short");
            self.emit_line(format!("{short} = icmp eq {uty} {cur}, {from}"));
            self.emit_line(format!("br i1 {short}, label %{one}, label %{fold}"));
            self.start_bb(&fold);
            self.emit_lane_fold(&s);
            self.emit_line(format!("br label %{one}"));
            self.start_bb(&one);
            let cur = self.next_reg("lane_i");
            self.emit_line(format!("{cur} = load {uty}, ptr {}", s.idx));
            let more = self.next_reg("lane_more");
            self.emit_line(format!("{more} = icmp ult {uty} {cur}, {to}"));
            self.emit_line(format!("br i1 {more}, label %{one_body}, label %{done}"));
            self.start_bb(&one_body);
            let v = self.emit_lane_iteration(l, &s, to, LaneRun { step: &one_step, stop: &done, inside: &[] })?;
            self.emit_lane_add(&s, &v);
            self.emit_slot_increment(&s.idx);
            self.emit_line(format!("br label %{one}"));
        } else {
            self.emit_line("unreachable".to_string());
        }

        // A group cut short, by the end of the block or by `break`: `k` of its values are in `vals`.
        self.start_bb(&finish);
        self.emit_lane_fold(&s);
        let had = self.next_reg("lane_had");
        self.emit_line(format!("{had} = load {uty}, ptr {}", s.k));
        self.emit_line(format!("store {uty} 0, ptr {}", s.k));
        let (late, late_body) = (self.next_bb("lane_late"), self.next_bb("lane_lbody"));
        self.emit_line(format!("br label %{late}"));
        self.start_bb(&late);
        let k = self.next_reg("lane_kv");
        self.emit_line(format!("{k} = load {uty}, ptr {}", s.k));
        let more = self.next_reg("lane_more");
        self.emit_line(format!("{more} = icmp ult {uty} {k}, {had}"));
        self.emit_line(format!("br i1 {more}, label %{late_body}, label %{done}"));
        self.start_bb(&late_body);
        let p = self.lane_ptr(&s, &k);
        let v = self.next_reg("lane_v");
        self.emit_line(format!("{v} = load {}, ptr {p}", s.ir));
        self.emit_lane_add(&s, &v);
        self.emit_slot_increment(&s.k);
        self.emit_line(format!("br label %{late}"));

        self.start_bb(&done);
        let res = self.next_reg("lane_res");
        self.emit_line(format!("{res} = load {}, ptr {}", s.ir, s.acc));
        Ok(res)
    }

    /// Finds how far groups can go before `slice[var]` would run off the end of any slice that every
    /// iteration indexes, so those checks happen once here and not in the vector code. The leftover loop
    /// takes over there with its checks in place, and stops the program at the same iteration as before.
    fn emit_checked_end(
        &mut self,
        l: &LaneLoop,
        from: &str,
        to: &str,
    ) -> Result<(Vec<String>, String), CodegenError> {
        if *l.loop_ty != self.usize_ty() {
            return Ok((Vec::new(), to.to_string()));
        }
        let mut changed = HashSet::new();
        WuffsBceState::collect_block_mutated_vars_no_index(l.body, &mut changed);
        let mut names = Vec::new();
        let tails = l.body.stmts.iter().map(|s| match s {
            Stmt::Tail(t) => Some(t),
            _ => None,
        });
        for t in tails.chain([l.body.tail.as_deref()]) {
            let go_on = match t {
                Some(TailStmt::Let { init, pattern, .. }) => {
                    let sure = always_indexed(init, l.var, &mut names);
                    WuffsBceState::collect_pattern_idents(pattern, &mut changed);
                    sure
                }
                Some(TailStmt::Assign { lhs, rhs, .. }) => {
                    always_indexed(rhs, l.var, &mut names) && always_indexed(lhs, l.var, &mut names)
                }
                Some(TailStmt::Assert { cond, .. } | TailStmt::Invariant { cond, .. }) => {
                    always_indexed(cond, l.var, &mut names)
                }
                Some(TailStmt::Expr(e)) => always_indexed(e, l.var, &mut names),
                _ => false,
            };
            if !go_on {
                break;
            }
        }
        if changed.contains(l.var) {
            names.clear();
        }
        names.retain(|n| {
            !changed.contains(n)
                && self.lookup_var(n).is_some_and(|v| matches!(v.ty, ValType::Slice { .. }))
        });
        let (mut lens, mut end) = (Vec::new(), to.to_string());
        for n in &names {
            let (_, len) = self.load_slice_ptr_len(n)?;
            let mut room = len.clone();
            if let Some(base) = l.base {
                room = self.emit_int_pick("usub.sat", &len, base);
            }
            end = self.emit_int_pick("umin", &end, &room);
            lens.push(len);
        }
        if !lens.is_empty() {
            end = self.emit_int_pick("umax", &end, from);
        }
        Ok((lens, end))
    }

    fn emit_int_pick(&mut self, pick: &str, a: &str, b: &str) -> String {
        let uty = self.usize_ir();
        let f = format!("llvm.{pick}.{uty}");
        self.mod_emit
            .declare_extern_raw(&f, format!("declare {uty} @{f}({uty}, {uty})"));
        let r = self.next_reg("lane_end");
        self.emit_line(format!("{r} = call {uty} @{f}({uty} {a}, {uty} {b})"));
        r
    }

    fn emit_lane_slots(&mut self, l: &LaneLoop, from: &str) -> LaneSlots {
        let uty = self.usize_ir();
        let ir = self.mod_emit.tctx.ir_ty(l.acc_ty);
        let lanes_ir = format!("<{LANES} x {ir}>");
        let (op, neutral) = match l.op {
            ReduceOp::Mul => ("fmul", "0x3FF0000000000000"),
            _ => ("fadd", "0x8000000000000000"),
        };
        let (vals, lanes) = (self.next_reg("lane_vals"), self.next_reg("lanes"));
        self.entry_allocas.push(format!("{vals} = alloca {lanes_ir}, align 64"));
        self.entry_allocas.push(format!("{lanes} = alloca {lanes_ir}, align 64"));
        let usize_ty = self.usize_ty();
        let s = LaneSlots {
            op,
            neutral,
            vals,
            lanes,
            acc: self.alloc_stack(l.acc_ty, "lane_acc"),
            idx: self.alloc_stack(&usize_ty, "lane_idx"),
            k: self.alloc_stack(&usize_ty, "lane_k"),
            user: self.alloc_stack(l.loop_ty, l.var),
            ir,
            lanes_ir,
        };
        let start = vec![format!("{} {neutral}", s.ir); LANES as usize].join(", ");
        self.emit_line(format!("store {} <{start}>, ptr {}, align 64", s.lanes_ir, s.lanes));
        self.emit_line(format!("store {} {neutral}, ptr {}", s.ir, s.acc));
        self.emit_line(format!("store {uty} {from}, ptr {}", s.idx));
        s
    }

    /// Adds the lanes together in halves, as the block's value so far.
    fn emit_lane_fold(&mut self, s: &LaneSlots) {
        let mut all = self.next_reg("lane_all");
        self.emit_line(format!("{all} = load {}, ptr {}, align 64", s.lanes_ir, s.lanes));
        let mut n = LANES;
        while n > 1 {
            let mut half = |high: u64| {
                let r = self.next_reg("lane_half");
                let picked: Vec<String> = (0..n / 2).map(|j| format!("i32 {}", j + high)).collect();
                self.emit_line(format!(
                    "{r} = shufflevector <{n} x {ir}> {all}, <{n} x {ir}> poison, <{m} x i32> <{}>",
                    picked.join(", "),
                    ir = s.ir,
                    m = n / 2,
                ));
                r
            };
            let (low, high) = (half(0), half(n / 2));
            n /= 2;
            all = self.next_reg("lane_all");
            self.emit_line(format!("{all} = {} <{n} x {}> {low}, {high}", s.op, s.ir));
        }
        let v = self.next_reg("lane_v");
        self.emit_line(format!("{v} = extractelement <1 x {}> {all}, i32 0", s.ir));
        self.emit_line(format!("store {} {v}, ptr {}", s.ir, s.acc));
    }

    fn emit_lane_add(&mut self, s: &LaneSlots, v: &str) {
        let (old, new) = (self.next_reg("lane_acc"), self.next_reg("lane_acc"));
        self.emit_line(format!("{old} = load {}, ptr {}", s.ir, s.acc));
        self.emit_line(format!("{new} = {} {} {old}, {v}", s.op, s.ir));
        self.emit_line(format!("store {} {new}, ptr {}", s.ir, s.acc));
    }

    /// The whole reduction on this thread, for places that can't hand it to the thread pool.
    pub(super) fn emit_lane_reduce(
        &mut self,
        l: &LaneLoop,
        init: &str,
        total: &str,
    ) -> Result<IrVal, CodegenError> {
        let uty = self.usize_ir();
        let ir = self.mod_emit.tctx.ir_ty(l.acc_ty);
        let usize_ty = self.usize_ty();
        let acc_slot = self.alloc_stack(l.acc_ty, "red_acc");
        self.emit_line(format!("store {ir} {init}, ptr {acc_slot}"));
        let from_slot = self.alloc_stack(&usize_ty, "lane_from");
        self.emit_line(format!("store {uty} 0, ptr {from_slot}"));
        let (size, _) = self.emit_lane_blocks(total, l.body);
        let (cond, block, done) =
            (self.next_bb("lb_cond"), self.next_bb("lb_block"), self.next_bb("lb_done"));
        self.emit_line(format!("br label %{cond}"));
        self.start_bb(&cond);
        let from = self.next_reg("lb_from");
        self.emit_line(format!("{from} = load {uty}, ptr {from_slot}"));
        let more = self.next_reg("lb_more");
        self.emit_line(format!("{more} = icmp ult {uty} {from}, {total}"));
        self.emit_line(format!("br i1 {more}, label %{block}, label %{done}"));
        self.start_bb(&block);
        let to = self.emit_block_end(&from, &size, total);
        let v = self.emit_lane_block(l, &from, &to)?;
        let acc = self.next_reg("cur_acc");
        self.emit_line(format!("{acc} = load {ir}, ptr {acc_slot}"));
        let a = IrVal { reg: acc, ty: l.acc_ty.clone() };
        let sum = self.emit_reduce_combine(l.op, a, IrVal { reg: v, ty: l.acc_ty.clone() }, l.line)?;
        self.emit_line(format!("store {ir} {}, ptr {acc_slot}", sum.reg));
        self.emit_line(format!("store {uty} {to}, ptr {from_slot}"));
        self.emit_line(format!("br label %{cond}"));
        self.start_bb(&done);
        let res = self.next_reg("red_res");
        self.emit_line(format!("{res} = load {ir}, ptr {acc_slot}"));
        Ok(IrVal { reg: res, ty: l.acc_ty.clone() })
    }

    /// `min(from + size, total)`, for a `from` below `total`.
    fn emit_block_end(&mut self, from: &str, size: &str, total: &str) -> String {
        let uty = self.usize_ir();
        let left = self.next_reg("lb_left");
        self.emit_line(format!("{left} = sub {uty} {total}, {from}"));
        let last = self.next_reg("lb_last");
        self.emit_line(format!("{last} = icmp ule {uty} {left}, {size}"));
        let full = self.next_reg("lb_full");
        self.emit_line(format!("{full} = add {uty} {from}, {size}"));
        let to = self.next_reg("lb_to");
        self.emit_line(format!("{to} = select i1 {last}, {uty} {total}, {uty} {full}"));
        to
    }

    /// Emits code that may not run, or may run again elsewhere: what the emitter learned from it, such as
    /// "`i` was checked against `b`", holds nowhere else.
    fn emit_and_forget<R>(&mut self, emit: impl FnOnce(&mut Self) -> R) -> R {
        macro_rules! keeping {
            ($($fact:ident),* $(,)?) => {{
                $(let $fact = self.$fact.clone();)*
                let res = emit(self);
                $(self.$fact = $fact;)*
                res
            }};
        }
        keeping!(
            expr_vals,
            proven_upper_bounds,
            proven_min_slice_lens,
            proven_const_u64,
            proven_var_const_lt,
            proven_sub_const,
            proven_var_window,
            proven_inbounds_slices,
            proven_plus1_slices,
            proven_var_lt,
            proven_var_interior,
            proven_mul_vars,
            proven_mul3_vars,
            proven_3d_idx,
            tensor_static_dims,
            closure_ast_bindings,
        )
    }

    /// Runs the body for iteration `idx` and leaves off in `run.step` with the value it gave, which
    /// is neutral after `continue`.
    fn emit_lane_iteration(
        &mut self,
        l: &LaneLoop,
        s: &LaneSlots,
        to: &str,
        run: LaneRun,
    ) -> Result<String, CodegenError> {
        let uty = self.usize_ir();
        let loop_ir = self.mod_emit.tctx.ir_mem_ty(l.loop_ty);
        let given = self.alloc_stack(l.acc_ty, "lane_given");
        self.emit_line(format!("store {} {}, ptr {given}", s.ir, s.neutral));
        let cur = self.next_reg("lane_i");
        self.emit_line(format!("{cur} = load {uty}, ptr {}", s.idx));
        if self.mod_emit.opt_level >= 2 {
            let below = self.next_reg("lane_below");
            self.emit_line(format!("{below} = icmp ult {uty} {cur}, {to}"));
            self.emit_assume(&below);
        }
        let usize_ty = self.usize_ty();
        let mut user = self.coerce(IrVal { reg: cur, ty: usize_ty }, l.loop_ty).reg;
        if let Some(base) = l.base {
            let sum = self.next_reg("lane_user");
            self.emit_line(format!("{sum} = add {loop_ir} {base}, {user}"));
            user = sum;
        }
        for len in run.inside {
            let below = self.next_reg("lane_below");
            self.emit_line(format!("{below} = icmp ult {loop_ir} {user}, {len}"));
            self.emit_assume(&below);
        }
        self.emit_line(format!("store {loop_ir} {user}, ptr {}", s.user));
        self.scopes.push(CodegenScope::Loop {
            continue_bb: run.step.to_string(),
            break_bb: run.stop.to_string(),
            aff_vars: Vec::new(),
        });
        self.bind_var(l.var.to_string(), s.user.clone(), l.loop_ty.clone(), None);
        let val = self.emit_and_forget(|e| e.emit_block(l.body, Some(l.acc_ty)))?;
        if let Some(stk) = self.vars.get_mut(l.var) {
            stk.pop();
        }
        let stop_idx = self.scopes.len() - 1;
        if !self.bb_terminated {
            if let Some(v) = val {
                let v = self.coerce(v, l.acc_ty);
                self.emit_line(format!("store {} {}, ptr {given}", s.ir, v.reg));
            }
            self.emit_scope_cleanup(stop_idx);
            self.emit_line(format!("br label %{}", run.step));
        }
        self.scopes.pop();
        self.start_bb(run.step);
        let v = self.next_reg("lane_v");
        self.emit_line(format!("{v} = load {}, ptr {given}", s.ir));
        Ok(v)
    }

    fn lane_ptr(&mut self, s: &LaneSlots, k: &str) -> String {
        let uty = self.usize_ir();
        let p = self.next_reg("lane_p");
        self.emit_line(format!(
            "{p} = getelementptr inbounds [{LANES} x {}], ptr {}, {uty} 0, {uty} {k}",
            s.ir, s.vals
        ));
        p
    }

    fn emit_slot_increment(&mut self, slot: &str) -> String {
        let uty = self.usize_ir();
        let old = self.next_reg("lane_old");
        self.emit_line(format!("{old} = load {uty}, ptr {slot}"));
        let new = self.next_reg("lane_new");
        self.emit_line(format!("{new} = add {uty} {old}, 1"));
        self.emit_line(format!("store {uty} {new}, ptr {slot}"));
        new
    }
}

impl ModuleEmitter {
    /// Asks for one group as a single vector step. Left alone, LLVM unrolls the short loop into
    /// `LANES` separate copies first and never puts them back together.
    fn lane_group_loop_md(&mut self) -> String {
        let id = self.md_counter;
        self.md_counter += 3;
        let (unroll, width) = (id + 1, id + 2);
        self.loop_metadata.push(format!("!{id} = distinct !{{!{id}, !{unroll}, !{width}}}"));
        self.loop_metadata.push(format!("!{unroll} = !{{!\"llvm.loop.unroll.disable\"}}"));
        self.loop_metadata.push(format!("!{width} = !{{!\"llvm.loop.vectorize.width\", i32 {LANES}}}"));
        format!(", !llvm.loop !{id}")
    }
}
