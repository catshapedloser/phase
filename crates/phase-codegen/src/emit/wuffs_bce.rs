//! Fast, decidable Wuffs/SPARK-style integer interval & affine difference-bound
//! fact propagator for fail-closed bounds-check elimination (BCE) in codegen.
//!
//! Design invariants (fail-closed soundness):
//! - NEVER prove an index in bounds unless BOTH non-negativity (`idx >= 0`) AND
//!   upper bound (`idx + width <= len`) AND overflow/underflow freedom on every
//!   intermediate arithmetic operation are statically guaranteed.
//! - Unbounded unsigned additions `p + k <= lim` outside overflow-checked
//!   `requires` contracts are NEVER assumed overflow-free unless `p` is already
//!   proven `<= type_max - k` (for example via interval bound, slice-length bound
//!   `<= isize::MAX`, or an inductive monotonic loop invariant).
//! - Any variable reassignment, shadowing, or `&mut` borrow immediately
//!   invalidates all intervals, difference constraints, and sum bounds referencing
//!   that variable.
//! - Every fact is about what the machine computes, not about the maths on paper:
//!   a value stored in a type it doesn't fit, two operands of different types, or a
//!   type wider than 64 bits gives no fact (`same_math`, `fits`).
//! - A variable that something else can write to (`let p = &mut x`) never has a fact
//!   (`aliased`), because the write doesn't name it.
//! - Control-flow joins (`if`/`else`, `match`, `switch`, short-circuit `&&`/`||`)
//!   conservatively compute interval hulls and relation intersections.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use phase_ast::{
    AssignOp, BinOp, Block, ElseBranch, Expr, ExprKind, Literal, Pattern, PatternKind, Stmt,
    TailStmt, UnaryOp,
};

/// Integer type width & signedness metadata queried from the enclosing emitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntTypeInfo {
    pub signed: bool,
    pub bits: u16,
}

impl IntTypeInfo {
    pub(crate) fn min_val(self) -> i128 {
        if self.bits == 0 || self.bits > 127 {
            return i128::MIN / 2;
        }
        if self.signed {
            -(1i128 << (self.bits - 1))
        } else {
            0
        }
    }

    pub(crate) fn max_val(self) -> i128 {
        if self.bits == 0 || self.bits > 127 {
            return i128::MAX / 2;
        }
        if self.signed {
            (1i128 << (self.bits - 1)) - 1
        } else {
            (1i128 << self.bits) - 1
        }
    }

    /// Ranges are kept in `i128`, which can't hold every `u128`, so wider types get none.
    fn tracked(self) -> bool {
        self.bits != 0 && self.bits <= 64
    }

    pub(crate) fn full_interval(self) -> Interval {
        Interval {
            lo: self.min_val(),
            hi: self.max_val(),
        }
    }
}

/// Environment lookup adapter so `wuffs_bce` stays decoupled from `FnEmitter`
/// and directly unit-testable on standalone AST snippets.
pub(crate) trait BceEnv {
    fn var_int_type(&self, name: &str) -> Option<IntTypeInfo>;
    fn const_int_val(&self, name: &str) -> Option<i128>;
    fn expr_int_type(&self, expr: &Expr) -> Option<IntTypeInfo>;
    fn ptr_bits(&self) -> u16;
    /// Returns `true` only when `name` is statically bound to a genuine
    /// slice, string, fixed-size array, or `soa table` (or a reference to one,
    /// or pointer to an `soa table`) whose `.len` / `.len()` is guaranteed to
    /// be the container length in `[0, isize::MAX]`. Fail-closed default is `false`.
    fn is_slice_len_receiver(&self, _name: &str) -> bool {
        false
    }
}

/// The scope just after `let name = ..`: `name` has its new type, everything else is as before.
struct Rebound<'a> {
    env: &'a dyn BceEnv,
    name: &'a str,
    ty: Option<IntTypeInfo>,
}

impl BceEnv for Rebound<'_> {
    fn var_int_type(&self, name: &str) -> Option<IntTypeInfo> {
        if name == self.name {
            self.ty
        } else {
            self.env.var_int_type(name)
        }
    }
    fn const_int_val(&self, name: &str) -> Option<i128> {
        if name == self.name {
            None
        } else {
            self.env.const_int_val(name)
        }
    }
    fn expr_int_type(&self, expr: &Expr) -> Option<IntTypeInfo> {
        self.env.expr_int_type(expr)
    }
    fn ptr_bits(&self) -> u16 {
        self.env.ptr_bits()
    }
    fn is_slice_len_receiver(&self, name: &str) -> bool {
        name != self.name && self.env.is_slice_len_receiver(name)
    }
}

/// Closed mathematical integer interval `[lo, hi]` with `lo <= hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Interval {
    pub lo: i128,
    pub hi: i128,
}

impl Interval {
    pub(crate) fn exact(v: i128) -> Self {
        Self { lo: v, hi: v }
    }

    /// Is every value in the range a value of `ty`? If not, storing it changes it.
    fn fits(self, ty: IntTypeInfo) -> bool {
        ty.tracked() && self.lo >= ty.min_val() && self.hi <= ty.max_val()
    }

    pub(crate) fn intersect(self, other: Self) -> Option<Self> {
        let lo = self.lo.max(other.lo);
        let hi = self.hi.min(other.hi);
        if lo <= hi {
            Some(Self { lo, hi })
        } else {
            None
        }
    }

    pub(crate) fn join(self, other: Self) -> Self {
        Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }
}

/// Symbolic atom in the difference-bound graph (`x - y <= c`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Atom {
    Var(String),
    SliceLen(String),
}

impl Atom {
    fn var_name(&self) -> &str {
        match self {
            Atom::Var(s) | Atom::SliceLen(s) => s.as_str(),
        }
    }
}

/// Target of a 2-variable overflow-free sum bound `a + b + offset <= target`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SumTarget {
    Atom(Atom),
    Const(u64),
}

/// Proven overflow-free inequality `a + b + offset <= target` where `a` and `b`
/// are non-negative scalar variable names (canonicalized `a <= b`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SumBound {
    a: String,
    b: String,
    offset: i128,
    target: SumTarget,
}

/// Extracted overflow-free linear index decomposition `v0 + v1 + const_off`.
#[derive(Debug, Clone)]
struct AffineTerm {
    vars: Vec<String>,
    const_off: i128,
}

/// Per-function Wuffs/SPARK affine & interval fact table.
#[derive(Debug, Clone, Default)]
pub(crate) struct WuffsBceState {
    intervals: BTreeMap<String, Interval>,
    slice_min_len: BTreeMap<String, u64>,
    slice_exact_len: BTreeMap<String, u64>,
    /// `diff_le[x][y] = c` means mathematical `x - y <= c` (no wraparound).
    diff_le: BTreeMap<Atom, BTreeMap<Atom, i128>>,
    sum_bounds: Vec<SumBound>,
    /// Scalar variables proven `0 <= v <= max_slice_len` (`isize::MAX`).
    bounded_by_slice: BTreeSet<String>,
    /// Variables of this function that can be written without being named, see
    /// [`names_written_through_borrows`]. No fact about one is ever kept.
    aliased: Arc<HashSet<String>>,
}

/// How the walk over "what does this change" looks at a place and at a method.
#[derive(Clone, Copy)]
struct Look {
    /// `s[i] = x` counts as a change of `s`.
    peel_index: bool,
    /// Methods on numbers don't change the number. Loops don't use this yet: they forget more.
    number_methods_read: bool,
}

impl Look {
    const NAMES: Self = Self { peel_index: false, number_methods_read: false };
    const THROUGH_INDEX: Self = Self { peel_index: true, number_methods_read: false };
}

const MAX_DIFF_HOPS: usize = 6;
const MAX_SUM_BOUNDS: usize = 128;

impl WuffsBceState {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// No facts yet, for a function where `aliased` can change behind their names.
    pub(crate) fn with_aliased(aliased: Arc<HashSet<String>>) -> Self {
        Self {
            aliased,
            ..Self::default()
        }
    }

    pub(crate) fn aliased(&self) -> &Arc<HashSet<String>> {
        &self.aliased
    }

    pub(crate) fn set_aliased(&mut self, aliased: Arc<HashSet<String>>) {
        self.aliased = aliased;
    }

    /// Does the machine see the same two numbers as the maths does? It gives both sides the
    /// left one's type, so a right side that doesn't fit is cut down before the operation.
    /// Comparing a signed with an unsigned number is the exception: that one is exact.
    pub(crate) fn same_math(&self, op: BinOp, lhs: &Expr, rhs: &Expr, env: &dyn BceEnv) -> bool {
        let own_type = |e: &Expr| {
            if Self::is_literal(e) {
                None
            } else if Self::extract_slice_len_name(e, env).is_some() {
                Some(Self::usize_type(env.ptr_bits()))
            } else {
                env.expr_int_type(e)
                    .or_else(|| Self::extract_ident(e).and_then(|n| env.var_int_type(n)))
            }
        };
        let (lt, rt) = (own_type(lhs), own_type(rhs));
        if let (Some(l), Some(r)) = (lt, rt) {
            if !l.tracked() || !r.tracked() {
                return false;
            }
            let compares = matches!(
                op,
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Eq | BinOp::Neq
            );
            if l == r || (compares && l.signed != r.signed) {
                return true;
            }
        }
        let Some(ty) = lt.or(rt) else {
            return Self::is_literal(lhs) && Self::is_literal(rhs);
        };
        [lhs, rhs].into_iter().all(|e| {
            self.eval_interval(e, env).is_some_and(|iv| iv.fits(ty))
        })
    }

    /// Does a variable of type `ty` hold exactly the number `init` stands for?
    /// Every step inside `init` has to keep to the maths too, because the callers go on to read it.
    pub(crate) fn stored_exactly(&self, init: &Expr, ty: IntTypeInfo, env: &dyn BceEnv) -> bool {
        let mut exact = self.eval_interval(init, env).is_some_and(|iv| iv.fits(ty));
        visit_exprs(init, &mut |e| {
            if let ExprKind::Binary { op, lhs, rhs } = &e.kind {
                exact = exact && self.same_math(*op, lhs, rhs, env);
            }
        });
        exact
    }

    /// Does a list made with this size have exactly that many places? A size wider than a pointer
    /// is cut down first. One below zero asks for more memory than there is and stops.
    pub(crate) fn is_list_len(&self, size: &Expr, env: &dyn BceEnv) -> bool {
        self.eval_interval(size, env).is_some_and(|iv| iv.fits(Self::usize_type(env.ptr_bits())))
            || env.expr_int_type(size).is_some_and(|t| t.signed && t.bits <= env.ptr_bits())
    }

    /// A number with no type of its own (`5`, not `5u8`): it takes the type of the other side.
    fn is_literal(expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Literal(Literal::Int { suffix: None, .. }) => true,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => Self::is_literal(inner),
            _ => false,
        }
    }

    #[inline]
    fn max_slice_len(ptr_bits: u16) -> i128 {
        if ptr_bits <= 32 {
            i32::MAX as i128
        } else {
            i64::MAX as i128
        }
    }

    #[inline]
    fn usize_type(ptr_bits: u16) -> IntTypeInfo {
        IntTypeInfo {
            signed: false,
            bits: if ptr_bits == 0 { 64 } else { ptr_bits },
        }
    }

    /// Invalidate every fact mentioning `name` (either as a scalar or a slice).
    pub(crate) fn invalidate_var(&mut self, name: &str) {
        self.intervals.remove(name);
        self.slice_min_len.remove(name);
        self.slice_exact_len.remove(name);
        self.bounded_by_slice.remove(name);
        let av = Atom::Var(name.to_string());
        let as_len = Atom::SliceLen(name.to_string());
        self.diff_le.remove(&av);
        self.diff_le.remove(&as_len);
        for edges in self.diff_le.values_mut() {
            edges.remove(&av);
            edges.remove(&as_len);
        }
        self.sum_bounds.retain(|sb| {
            sb.a != name
                && sb.b != name
                && !matches!(&sb.target, SumTarget::Atom(at) if at.var_name() == name)
        });
    }

    /// Filter facts for a `par for` worker body by removing all mutated/reassigned vars.
    pub(crate) fn filter_for_par_worker(&self, excluded: &HashSet<String>) -> Self {
        let mut out = self.clone();
        for name in excluded {
            out.invalidate_var(name);
        }
        out
    }

    /// Conservative lattice join of two control-flow paths (`then` and `else`).
    pub(crate) fn join(a: &Self, b: &Self) -> Self {
        let mut out = Self::with_aliased(a.aliased.clone());

        for (k, ia) in &a.intervals {
            if let Some(ib) = b.intervals.get(k) {
                out.intervals.insert(k.clone(), ia.join(*ib));
            }
        }

        for (k, &la) in &a.slice_min_len {
            if let Some(&lb) = b.slice_min_len.get(k) {
                out.slice_min_len.insert(k.clone(), la.min(lb));
            }
        }

        for (k, &la) in &a.slice_exact_len {
            if b.slice_exact_len.get(k) == Some(&la) {
                out.slice_exact_len.insert(k.clone(), la);
            }
        }

        for (src, edges_a) in &a.diff_le {
            for (dst, &ca) in edges_a {
                if let Some(cb) = b.query_diff_le(src, dst) {
                    out.add_diff_le(src.clone(), dst.clone(), ca.max(cb));
                }
            }
        }
        for (src, edges_b) in &b.diff_le {
            for (dst, &cb) in edges_b {
                if out
                    .diff_le
                    .get(src)
                    .and_then(|m| m.get(dst))
                    .is_none()
                {
                    if let Some(ca) = a.query_diff_le(src, dst) {
                        out.add_diff_le(src.clone(), dst.clone(), ca.max(cb));
                    }
                }
            }
        }

        for sba in &a.sum_bounds {
            if let Some(sbb) = b
                .sum_bounds
                .iter()
                .find(|x| x.a == sba.a && x.b == sba.b && x.target == sba.target)
            {
                out.add_sum_bound(
                    sba.a.clone(),
                    sba.b.clone(),
                    sba.offset.min(sbb.offset),
                    sba.target.clone(),
                );
            }
        }

        for v in &a.bounded_by_slice {
            if b.bounded_by_slice.contains(v) {
                out.bounded_by_slice.insert(v.clone());
            }
        }

        out
    }

    fn add_diff_le(&mut self, x: Atom, y: Atom, c: i128) {
        if x == y || self.aliased.contains(x.var_name()) || self.aliased.contains(y.var_name()) {
            return;
        }
        let entry = self.diff_le.entry(x.clone()).or_default();
        match entry.get_mut(&y) {
            Some(prev) => {
                if c < *prev {
                    *prev = c;
                }
            }
            None => {
                entry.insert(y.clone(), c);
            }
        }
        // If `Var(v) - SliceLen(s) <= 0` or `Var(v) - Var(u) <= 0` where `u` is slice-bounded,
        // mark `v` as bounded by `max_slice_len` when `v` is known non-negative.
        if let Atom::Var(vn) = &x {
            if c <= 0 {
                let target_bounded = match &y {
                    Atom::SliceLen(_) => true,
                    Atom::Var(un) => self.bounded_by_slice.contains(un),
                };
                if target_bounded {
                    self.bounded_by_slice.insert(vn.clone());
                }
            }
        }
    }

    fn add_sum_bound(&mut self, a: String, b: String, offset: i128, target: SumTarget) {
        let target_aliased =
            matches!(&target, SumTarget::Atom(t) if self.aliased.contains(t.var_name()));
        if target_aliased || self.aliased.contains(&a) || self.aliased.contains(&b) {
            return;
        }
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        if let Some(existing) = self
            .sum_bounds
            .iter_mut()
            .find(|sb| sb.a == a && sb.b == b && sb.target == target)
        {
            if offset > existing.offset {
                existing.offset = offset;
            }
            return;
        }
        if self.sum_bounds.len() < MAX_SUM_BOUNDS {
            self.sum_bounds.push(SumBound {
                a,
                b,
                offset,
                target,
            });
        }
    }

    fn tighten_interval(&mut self, name: &str, iv: Interval, env: &dyn BceEnv) {
        let Some(ty) = env.var_int_type(name).filter(|t| t.tracked()) else {
            return;
        };
        if self.aliased.contains(name) {
            return;
        }
        let base = self
            .intervals
            .get(name)
            .copied()
            .unwrap_or_else(|| ty.full_interval());
        let Some(next) = base.intersect(iv) else {
            return;
        };
        if next.lo >= 0 && next.hi <= Self::max_slice_len(env.ptr_bits()) {
            self.bounded_by_slice.insert(name.to_string());
        }
        self.intervals.insert(name.to_string(), next);
        if next.lo > base.lo {
            self.propagate_lower_bound_from(Atom::Var(name.to_string()), next.lo, env);
        }
    }

    fn tighten_slice_min_len(&mut self, slice: &str, min_len: u64) -> bool {
        if self.aliased.contains(slice) {
            return false;
        }
        let entry = self.slice_min_len.entry(slice.to_string()).or_insert(0);
        if min_len > *entry {
            *entry = min_len;
            true
        } else {
            false
        }
    }

    fn set_slice_exact_len(&mut self, slice: &str, len: u64) {
        if !self.aliased.contains(slice) {
            self.slice_exact_len.insert(slice.to_string(), len);
        }
    }

    /// Propagate a proven mathematical lower bound `start >= start_lo` forward
    /// along `diff_le` edges (`u - v <= w` => `v >= u - w`) within `MAX_DIFF_HOPS`.
    /// Updates `slice_min_len` for reachable `Atom::SliceLen` targets and tightens
    /// `intervals[vn].lo` for reachable `Atom::Var` targets (checked arithmetic only).
    fn propagate_lower_bound_from(&mut self, start: Atom, start_lo: i128, env: &dyn BceEnv) {
        if !self.diff_le.contains_key(&start) {
            return;
        }
        let mut best_lo: BTreeMap<Atom, i128> = BTreeMap::new();
        let mut queue: VecDeque<(Atom, i128, usize)> = VecDeque::new();
        best_lo.insert(start.clone(), start_lo);
        queue.push_back((start, start_lo, 0));

        while let Some((node, lo, depth)) = queue.pop_front() {
            if depth >= MAX_DIFF_HOPS {
                continue;
            }
            if best_lo.get(&node).copied().unwrap_or(i128::MIN) > lo {
                continue;
            }
            let Some(edges) = self.diff_le.get(&node).cloned() else {
                continue;
            };
            for (dst, w) in edges {
                let Some(dst_lo) = lo.checked_sub(w) else {
                    continue;
                };
                if dst_lo <= best_lo.get(&dst).copied().unwrap_or(i128::MIN) {
                    continue;
                }
                match &dst {
                    Atom::SliceLen(sl) => {
                        if dst_lo <= 0 || dst_lo > u64::MAX as i128 {
                            continue;
                        }
                        let prev_min = self.slice_min_len.get(sl).copied().unwrap_or(0) as i128;
                        if dst_lo > prev_min {
                            self.tighten_slice_min_len(sl, dst_lo as u64);
                            best_lo.insert(dst.clone(), dst_lo);
                            queue.push_back((dst, dst_lo, depth + 1));
                        }
                    }
                    Atom::Var(vn) => {
                        let Some(v_ty) = env.var_int_type(vn) else {
                            continue;
                        };
                        if dst_lo > v_ty.max_val() {
                            continue;
                        }
                        let cur = self
                            .intervals
                            .get(vn)
                            .copied()
                            .unwrap_or_else(|| v_ty.full_interval());
                        if dst_lo > cur.lo && dst_lo <= cur.hi {
                            let next = Interval {
                                lo: dst_lo,
                                hi: cur.hi,
                            };
                            if next.lo >= 0 && next.hi <= Self::max_slice_len(env.ptr_bits()) {
                                self.bounded_by_slice.insert(vn.clone());
                            }
                            self.intervals.insert(vn.clone(), next);
                            best_lo.insert(dst.clone(), dst_lo);
                            queue.push_back((dst, dst_lo, depth + 1));
                        }
                    }
                }
            }
        }
    }

    /// Shortest-path query in the sparse difference graph: finds smallest proven `c`
    /// such that `src - dst <= c` within `MAX_DIFF_HOPS` edges.
    pub(crate) fn query_diff_le(&self, src: &Atom, dst: &Atom) -> Option<i128> {
        if src == dst {
            return Some(0);
        }
        if let Some(direct) = self.diff_le.get(src).and_then(|m| m.get(dst)) {
            // Still check 2-hop only if direct isn't already tight? Actually bounded BFS/relaxation
            // finds the minimum across all short paths in microseconds.
            let _ = direct;
        }
        let mut best: BTreeMap<&Atom, i128> = BTreeMap::new();
        best.insert(src, 0);
        let mut frontier: VecDeque<(&Atom, i128, usize)> = VecDeque::new();
        frontier.push_back((src, 0, 0));

        while let Some((node, cost, depth)) = frontier.pop_front() {
            if depth >= MAX_DIFF_HOPS {
                continue;
            }
            if best.get(node).copied().unwrap_or(i128::MAX) < cost {
                continue;
            }
            if let Some(edges) = self.diff_le.get(node) {
                for (next, &w) in edges {
                    let Some(ncost) = cost.checked_add(w) else {
                        continue;
                    };
                    let prev = best.get(next).copied().unwrap_or(i128::MAX);
                    if ncost < prev {
                        best.insert(next, ncost);
                        if next != dst {
                            frontier.push_back((next, ncost, depth + 1));
                        }
                    }
                }
            }
        }
        best.get(dst).copied()
    }

    /// Returns `true` if `var` is proven `0 <= var <= isize::MAX` (slice-bounded).
    fn is_var_slice_bounded(&self, name: &str, env: &dyn BceEnv) -> bool {
        if self.bounded_by_slice.contains(name) && !self.aliased.contains(name) {
            return true;
        }
        if let Some(iv) = self.var_interval(name, env) {
            if iv.lo >= 0 && iv.hi <= Self::max_slice_len(env.ptr_bits()) {
                return true;
            }
        }
        false
    }

    /// Current closed interval for a variable or compile-time constant.
    pub(crate) fn var_interval(&self, name: &str, env: &dyn BceEnv) -> Option<Interval> {
        if let Some(c) = env.const_int_val(name) {
            return Some(Interval::exact(c));
        }
        let full = env.var_int_type(name).filter(|t| t.tracked())?.full_interval();
        Some(
            self.intervals
                .get(name)
                .and_then(|iv| iv.intersect(full))
                .unwrap_or(full),
        )
    }

    /// Extract receiver name from `s.len` or `s.len()` ONLY when `env` confirms
    /// `s` is a genuine slice, string, fixed-size array, or `soa table`
    /// (never an arbitrary user struct with a `.len` field or method).
    pub(crate) fn extract_slice_len_name<'a>(expr: &'a Expr, env: &dyn BceEnv) -> Option<&'a str> {
        let name = match &expr.kind {
            ExprKind::FieldAccess { target, field } if field == "len" => {
                if let ExprKind::Path(p) = &target.kind {
                    if p.segments.len() == 1 {
                        Some(p.segments[0].as_str())
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            ExprKind::Call { callee, args, .. } if args.is_empty() => {
                if let ExprKind::FieldAccess { target, field } = &callee.kind {
                    if field == "len" {
                        if let ExprKind::Path(p) = &target.kind {
                            if p.segments.len() == 1 {
                                Some(p.segments[0].as_str())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        }?;
        env.is_slice_len_receiver(name).then_some(name)
    }

    fn extract_ident(expr: &Expr) -> Option<&str> {
        match &expr.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => Some(p.segments[0].as_str()),
            _ => None,
        }
    }

    fn extract_const_i128(expr: &Expr, env: &dyn BceEnv) -> Option<i128> {
        match &expr.kind {
            ExprKind::Literal(Literal::Int { value, .. }) => Some(*value as i128),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => Self::extract_const_i128(inner, env)?.checked_neg(),
            ExprKind::Path(p) if p.segments.len() == 1 => env.const_int_val(&p.segments[0]),
            ExprKind::Cast { expr: inner, .. } => {
                let v = Self::extract_const_i128(inner, env)?;
                let dst = env.expr_int_type(expr)?;
                if v >= dst.min_val() && v <= dst.max_val() {
                    Some(v)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn is_nonneg_atom(&self, atom: &Atom, env: &dyn BceEnv) -> bool {
        match atom {
            Atom::SliceLen(_) => true,
            Atom::Var(vn) => self
                .var_interval(vn, env)
                .is_some_and(|iv| iv.lo >= 0),
        }
    }

    fn expr_type_or_usize(&self, expr: &Expr, env: &dyn BceEnv) -> IntTypeInfo {
        if let Some(t) = env.expr_int_type(expr) {
            return t;
        }
        if let Some(name) = Self::extract_ident(expr) {
            if let Some(t) = env.var_int_type(name) {
                return t;
            }
        }
        Self::usize_type(env.ptr_bits())
    }

    /// Sound closed-interval evaluator for arbitrary integer expressions.
    /// Every arithmetic op checks overflow/underflow against the expression's bit width
    /// and falls back to the full type range on any wraparound risk.
    pub(crate) fn eval_interval(&self, expr: &Expr, env: &dyn BceEnv) -> Option<Interval> {
        if !Self::is_literal(expr) && env.expr_int_type(expr).is_some_and(|t| !t.tracked()) {
            return None;
        }
        match &expr.kind {
            ExprKind::Literal(Literal::Int { value, .. }) => {
                i128::try_from(*value).ok().map(Interval::exact)
            }
            ExprKind::Path(p) if p.segments.len() == 1 => self.var_interval(&p.segments[0], env),
            ExprKind::FieldAccess { .. } | ExprKind::Call { .. } => {
                if let Some(sname) = Self::extract_slice_len_name(expr, env) {
                    let lo = self.slice_min_len.get(sname).copied().unwrap_or(0) as i128;
                    let hi = self
                        .slice_exact_len
                        .get(sname)
                        .map(|&v| v as i128)
                        .unwrap_or_else(|| Self::max_slice_len(env.ptr_bits()));
                    return Some(Interval {
                        lo: lo.min(hi),
                        hi,
                    });
                }
                env.expr_int_type(expr).map(IntTypeInfo::full_interval)
            }
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => {
                let ty = env.expr_int_type(expr)?;
                let iv = self.eval_interval(inner, env)?;
                let lo = iv.hi.checked_neg();
                let hi = iv.lo.checked_neg();
                match (lo, hi) {
                    (Some(l), Some(h)) if l >= ty.min_val() && h <= ty.max_val() => {
                        Some(Interval { lo: l, hi: h })
                    }
                    _ => Some(ty.full_interval()),
                }
            }
            ExprKind::Cast { expr: inner, .. } => {
                let dst_ty = env.expr_int_type(expr)?;
                if let Some(src_iv) = self.eval_interval(inner, env) {
                    if src_iv.lo >= dst_ty.min_val() && src_iv.hi <= dst_ty.max_val() {
                        return Some(src_iv);
                    }
                }
                Some(dst_ty.full_interval())
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let ty = env.expr_int_type(expr).or_else(|| {
                    env.expr_int_type(lhs)
                        .or_else(|| env.expr_int_type(rhs))
                })?;
                // Both sides are worked out in the left one's type (a literal takes the other's).
                // One that doesn't fit is cut down first, so its range says nothing.
                let sides_ty = if Self::is_literal(lhs) {
                    env.expr_int_type(rhs)
                } else {
                    env.expr_int_type(lhs)
                }
                .unwrap_or(ty);
                if !ty.tracked() || !sides_ty.tracked() {
                    return None;
                }
                let lhs_iv = self.eval_interval(lhs, env).unwrap_or(sides_ty.full_interval());
                let rhs_iv = self.eval_interval(rhs, env).unwrap_or(sides_ty.full_interval());
                if !lhs_iv.fits(sides_ty) || !rhs_iv.fits(sides_ty) {
                    return Some(ty.full_interval());
                }
                match op {
                    BinOp::BitAnd => {
                        let li = Some(lhs_iv);
                        let ri = Some(rhs_iv);
                        let mut hi: Option<i128> = None;
                        if let Some(l) = li {
                            if l.lo >= 0 {
                                hi = Some(hi.map_or(l.hi, |h| h.min(l.hi)));
                            }
                        }
                        if let Some(r) = ri {
                            if r.lo >= 0 {
                                hi = Some(hi.map_or(r.hi, |h| h.min(r.hi)));
                            }
                        }
                        if let Some(h) = hi {
                            return Some(Interval {
                                lo: 0,
                                hi: h.min(ty.max_val()),
                            });
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::BitOr => {
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if li.lo >= 0 && ri.lo >= 0 {
                            let combined = (li.hi as u128) | (ri.hi as u128);
                            let hi_mask = if combined == 0 {
                                0i128
                            } else {
                                let bits_used = 128 - combined.leading_zeros();
                                if bits_used >= 127 {
                                    ty.max_val()
                                } else {
                                    ((1u128 << bits_used) - 1) as i128
                                }
                            };
                            return Some(Interval {
                                lo: li.lo.max(ri.lo),
                                hi: hi_mask.min(ty.max_val()),
                            });
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Shr => {
                        let li = lhs_iv;
                        let s = rhs_iv.lo;
                        if li.lo >= 0 && s == rhs_iv.hi && s >= 0 && s < i128::from(ty.bits) {
                            let sh = s as u32;
                            return Some(Interval {
                                lo: li.lo >> sh,
                                hi: li.hi >> sh,
                            });
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Shl => {
                        let li = lhs_iv;
                        let s = rhs_iv.lo;
                        if li.lo >= 0 && s == rhs_iv.hi && s >= 0 && s < i128::from(ty.bits) {
                            let sh = s as u32;
                            if let (Some(lo), Some(hi)) =
                                (li.lo.checked_shl(sh), li.hi.checked_shl(sh))
                            {
                                if hi <= ty.max_val() {
                                    return Some(Interval { lo, hi });
                                }
                            }
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Add => {
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if let (Some(lo), Some(hi)) = (li.lo.checked_add(ri.lo), li.hi.checked_add(ri.hi)) {
                            if lo >= ty.min_val() && hi <= ty.max_val() {
                                return Some(Interval { lo, hi });
                            }
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Sub => {
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if let (Some(lo), Some(hi)) = (li.lo.checked_sub(ri.hi), li.hi.checked_sub(ri.lo)) {
                            if lo >= ty.min_val() && hi <= ty.max_val() {
                                return Some(Interval { lo, hi });
                            }
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Mul => {
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if li.lo >= 0 && ri.lo >= 0 {
                            if let (Some(lo), Some(hi)) =
                                (li.lo.checked_mul(ri.lo), li.hi.checked_mul(ri.hi))
                            {
                                if hi <= ty.max_val() {
                                    return Some(Interval { lo, hi });
                                }
                            }
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Div => {
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if li.lo >= 0 && ri.lo >= 1 && ri.hi >= 1 {
                            return Some(Interval {
                                lo: li.lo / ri.hi,
                                hi: li.hi / ri.lo,
                            });
                        }
                        Some(ty.full_interval())
                    }
                    BinOp::Rem => {
                        // Phase traps on division/modulo by zero prior to returning a value.
                        let li = lhs_iv;
                        let ri = rhs_iv;
                        if li.lo >= 0 && ri.lo >= 0 && ri.hi >= 1 {
                            return Some(Interval {
                                lo: 0,
                                hi: (ri.hi - 1).min(li.hi),
                            });
                        }
                        Some(ty.full_interval())
                    }
                    _ => Some(ty.full_interval()),
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch: Some(else_br),
            } => {
                let then_tail = Self::single_tail_expr(then_block)?;
                let mut ts = self.clone();
                ts.record_cond(cond, env);
                let ti = ts.eval_interval(then_tail, env)?;

                let mut es = self.clone();
                es.record_negated_cond(cond, env);
                let ei = match else_br {
                    ElseBranch::Block(eb) => es.eval_interval(Self::single_tail_expr(eb)?, env)?,
                    ElseBranch::If(eif) => es.eval_interval(eif, env)?,
                };
                Some(ti.join(ei))
            }
            ExprKind::Block(b) => Self::single_tail_expr(b).and_then(|t| self.eval_interval(t, env)),
            _ => env.expr_int_type(expr).map(IntTypeInfo::full_interval),
        }
    }

    fn single_tail_expr(block: &Block) -> Option<&Expr> {
        if !block.stmts.is_empty() {
            return None;
        }
        match block.tail.as_deref() {
            Some(TailStmt::Expr(e)) => Some(e),
            _ => None,
        }
    }

    /// Record facts from an overflow-checked `requires` contract.
    pub(crate) fn record_requires(&mut self, cond: &Expr, env: &dyn BceEnv) {
        self.record_cond_inner(cond, env, true);
    }

    /// Record facts from a branch/loop/assert condition (`from_contract = false`).
    pub(crate) fn record_cond(&mut self, cond: &Expr, env: &dyn BceEnv) {
        self.record_cond_inner(cond, env, false);
    }

    /// Record facts from the negation of `cond` (`else` arm, post-early-return, RHS of `||`).
    pub(crate) fn record_negated_cond(&mut self, cond: &Expr, env: &dyn BceEnv) {
        match &cond.kind {
            ExprKind::Binary {
                op: BinOp::OrOr,
                lhs,
                rhs,
            } => {
                // De Morgan: !(A || B) => !A && !B, evaluated left-to-right.
                // `rhs` runs after `lhs` when `lhs` is false, so invalidate anything `rhs` may mutate.
                self.record_negated_cond(lhs, env);
                let mut mut_rhs = HashSet::new();
                Self::collect_expr_mutated_vars(rhs, &mut mut_rhs);
                for v in &mut_rhs {
                    self.invalidate_var(v);
                }
                self.record_negated_cond(rhs, env);
            }
            ExprKind::Binary {
                op: BinOp::AndAnd,
                lhs,
                rhs,
            } => {
                // !(A && B) => !A || !B: either lhs ran alone or both ran; record neither branch.
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(lhs, &mut mut_all);
                Self::collect_expr_mutated_vars(rhs, &mut mut_all);
                for v in &mut_all {
                    self.invalidate_var(v);
                }
            }
            ExprKind::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => {
                self.record_cond(inner, env);
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(lhs, &mut mut_all);
                Self::collect_expr_mutated_vars(rhs, &mut mut_all);
                if !mut_all.is_empty() {
                    for v in &mut_all {
                        self.invalidate_var(v);
                    }
                    return;
                }
                let flipped = match op {
                    BinOp::Lt => Some(BinOp::Ge),
                    BinOp::Le => Some(BinOp::Gt),
                    BinOp::Gt => Some(BinOp::Le),
                    BinOp::Ge => Some(BinOp::Lt),
                    BinOp::Eq => Some(BinOp::Neq),
                    BinOp::Neq => Some(BinOp::Eq),
                    _ => None,
                };
                if let Some(fop) = flipped {
                    self.record_cmp(fop, lhs, rhs, env, false);
                }
            }
            _ => {
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(cond, &mut mut_all);
                for v in &mut_all {
                    self.invalidate_var(v);
                }
            }
        }
    }

    /// Record `var == val` (used by `switch` arms and equality guards) and
    /// specialize any matching 2-var sum bounds into direct difference constraints.
    pub(crate) fn record_eq_const(&mut self, var: &str, val: i128, env: &dyn BceEnv) {
        self.tighten_interval(var, Interval::exact(val), env);
        // Specialize `a + var + off <= target` into `a - target <= -(val + off)`.
        let mut derived_diffs: Vec<(Atom, Atom, i128)> = Vec::new();
        let mut derived_ivs: Vec<(String, Interval)> = Vec::new();
        for sb in &self.sum_bounds {
            let other = if sb.a == var {
                Some(&sb.b)
            } else if sb.b == var {
                Some(&sb.a)
            } else {
                None
            };
            if let Some(other_v) = other {
                if let Some(sum_c) = val.checked_add(sb.offset) {
                    match &sb.target {
                        SumTarget::Atom(t_atom) => {
                            if let Some(neg) = sum_c.checked_neg() {
                                derived_diffs.push((Atom::Var(other_v.clone()), t_atom.clone(), neg));
                            }
                        }
                        SumTarget::Const(c) => {
                            let hi = (*c as i128).saturating_sub(sum_c);
                            if hi >= 0 {
                                derived_ivs.push((other_v.clone(), Interval { lo: 0, hi }));
                            }
                        }
                    }
                }
            }
        }
        for (src, dst, c) in derived_diffs {
            self.add_diff_le(src, dst, c);
        }
        for (vn, iv) in derived_ivs {
            self.tighten_interval(&vn, iv, env);
        }
    }

    fn record_cond_inner(&mut self, cond: &Expr, env: &dyn BceEnv, from_contract: bool) {
        match &cond.kind {
            ExprKind::Binary {
                op: BinOp::AndAnd,
                lhs,
                rhs,
            } => {
                self.record_cond_inner(lhs, env, from_contract);
                let mut mut_rhs = HashSet::new();
                Self::collect_expr_mutated_vars(rhs, &mut mut_rhs);
                for v in &mut_rhs {
                    self.invalidate_var(v);
                }
                self.record_cond_inner(rhs, env, from_contract);
            }
            ExprKind::Binary {
                op: BinOp::OrOr,
                lhs,
                rhs,
            } => {
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(lhs, &mut mut_all);
                Self::collect_expr_mutated_vars(rhs, &mut mut_all);
                for v in &mut_all {
                    self.invalidate_var(v);
                }
            }
            ExprKind::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => {
                if !from_contract {
                    self.record_negated_cond(inner, env);
                } else {
                    let mut mut_all = HashSet::new();
                    Self::collect_expr_mutated_vars(inner, &mut mut_all);
                    for v in &mut_all {
                        self.invalidate_var(v);
                    }
                }
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(lhs, &mut mut_all);
                Self::collect_expr_mutated_vars(rhs, &mut mut_all);
                if !mut_all.is_empty() {
                    for v in &mut_all {
                        self.invalidate_var(v);
                    }
                    return;
                }
                self.record_cmp(*op, lhs, rhs, env, from_contract);
            }
            _ => {
                let mut mut_all = HashSet::new();
                Self::collect_expr_mutated_vars(cond, &mut mut_all);
                for v in &mut_all {
                    self.invalidate_var(v);
                }
            }
        }
    }

    fn record_cmp(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        env: &dyn BceEnv,
        from_contract: bool,
    ) {
        if !self.same_math(op, lhs, rhs, env) {
            return;
        }
        match op {
            BinOp::Lt => self.record_le_expr(lhs, rhs, -1, env, from_contract),
            BinOp::Le => self.record_le_expr(lhs, rhs, 0, env, from_contract),
            BinOp::Gt => self.record_le_expr(rhs, lhs, -1, env, from_contract),
            BinOp::Ge => self.record_le_expr(rhs, lhs, 0, env, from_contract),
            BinOp::Eq => {
                self.record_le_expr(lhs, rhs, 0, env, from_contract);
                self.record_le_expr(rhs, lhs, 0, env, from_contract);
                if let (Some(v), Some(c)) = (Self::extract_ident(lhs), Self::extract_const_i128(rhs, env)) {
                    if env.const_int_val(v).is_none() {
                        self.record_eq_const(v, c, env);
                    }
                } else if let (Some(c), Some(v)) = (Self::extract_const_i128(lhs, env), Self::extract_ident(rhs)) {
                    if env.const_int_val(v).is_none() {
                        self.record_eq_const(v, c, env);
                    }
                }
                if let (Some(sl), Some(c)) = (Self::extract_slice_len_name(lhs, env), Self::extract_const_i128(rhs, env)) {
                    if c >= 0 && c <= u64::MAX as i128 {
                        if self.tighten_slice_min_len(sl, c as u64) {
                            self.propagate_lower_bound_from(Atom::SliceLen(sl.to_string()), c, env);
                        }
                        self.set_slice_exact_len(sl, c as u64);
                    }
                } else if let (Some(c), Some(sl)) = (Self::extract_const_i128(lhs, env), Self::extract_slice_len_name(rhs, env)) {
                    if c >= 0 && c <= u64::MAX as i128 {
                        if self.tighten_slice_min_len(sl, c as u64) {
                            self.propagate_lower_bound_from(Atom::SliceLen(sl.to_string()), c, env);
                        }
                        self.set_slice_exact_len(sl, c as u64);
                    }
                }
            }
            BinOp::Neq => {
                self.record_neq_expr(lhs, rhs, env);
            }
            _ => {}
        }
    }

    fn record_neq_expr(&mut self, lhs: &Expr, rhs: &Expr, env: &dyn BceEnv) {
        // 1. `v != CONST`: tighten endpoint if CONST matches lo or hi.
        let vc = if let (Some(v), Some(c)) = (Self::extract_ident(lhs), Self::extract_const_i128(rhs, env)) {
            Some((v, c))
        } else if let (Some(c), Some(v)) = (Self::extract_const_i128(lhs, env), Self::extract_ident(rhs)) {
            Some((v, c))
        } else {
            None
        };
        if let Some((v, c)) = vc {
            if let Some(iv) = self.var_interval(v, env) {
                if c == iv.lo && iv.lo < iv.hi {
                    self.tighten_interval(v, Interval { lo: iv.lo + 1, hi: iv.hi }, env);
                } else if c == iv.hi && iv.lo < iv.hi {
                    self.tighten_interval(v, Interval { lo: iv.lo, hi: iv.hi - 1 }, env);
                }
            }
        }
        // 2. `a != b`: if `a - b <= 0`, tighten to `a - b <= -1`; if `b - a <= 0`, tighten to `b - a <= -1`.
        if let (Some(la), Some(ra)) = (self.extract_simple_atom(lhs, env), self.extract_simple_atom(rhs, env)) {
            if self.query_diff_le(&la, &ra).is_some_and(|d| d <= 0) {
                self.add_diff_le(la, ra, -1);
            } else if self.query_diff_le(&ra, &la).is_some_and(|d| d <= 0) {
                self.add_diff_le(ra, la, -1);
            }
            return;
        }
        // 3. `(p + k) != b` where `p + k` is overflow-free and `p - b <= -k` => `p - b <= -(k + 1)`.
        let check_shift_neq = |this: &mut Self, add_e: &Expr, other_e: &Expr| {
            let Some(other_atom) = this.extract_simple_atom(other_e, env) else {
                return;
            };
            if let Some((v, k)) = this.extract_overflow_free_var_plus_const(add_e, env, false) {
                let va = Atom::Var(v);
                if this.query_diff_le(&va, &other_atom).is_some_and(|d| d <= -k) {
                    this.add_diff_le(va, other_atom, -(k + 1));
                }
            }
        };
        check_shift_neq(self, lhs, rhs);
        check_shift_neq(self, rhs, lhs);
    }

    fn extract_simple_atom(&self, expr: &Expr, env: &dyn BceEnv) -> Option<Atom> {
        if let Some(sl) = Self::extract_slice_len_name(expr, env) {
            return Some(Atom::SliceLen(sl.to_string()));
        }
        if let Some(v) = Self::extract_ident(expr) {
            if env.const_int_val(v).is_none() && env.var_int_type(v).is_some_and(|t| t.tracked()) {
                return Some(Atom::Var(v.to_string()));
            }
        }
        None
    }

    /// Extracts `(var, k)` from `var + k` or `k + var` ONLY when `var + k` is proven
    /// overflow-free (`from_contract == true` OR `var` has a safe upper bound).
    fn extract_overflow_free_var_plus_const(
        &self,
        expr: &Expr,
        env: &dyn BceEnv,
        from_contract: bool,
    ) -> Option<(String, i128)> {
        let ExprKind::Binary {
            op: BinOp::Add,
            lhs,
            rhs,
        } = &expr.kind
        else {
            return None;
        };
        if !self.same_math(BinOp::Add, lhs, rhs, env) {
            return None;
        }
        let (v, k) = if let (Some(v), Some(k)) =
            (Self::extract_ident(lhs), Self::extract_const_i128(rhs, env))
        {
            (v, k)
        } else if let (Some(k), Some(v)) =
            (Self::extract_const_i128(lhs, env), Self::extract_ident(rhs))
        {
            (v, k)
        } else {
            return None;
        };
        if env.const_int_val(v).is_some() || k < 0 {
            return None;
        }
        if from_contract {
            return Some((v.to_string(), k));
        }
        let ty = self.expr_type_or_usize(expr, env);
        // Must prove `v + k` cannot overflow `ty`!
        let safe_hi = self
            .var_interval(v, env)
            .is_some_and(|iv| iv.lo >= 0 && iv.hi.checked_add(k).is_some_and(|s| s <= ty.max_val()));
        let safe_slice = !ty.signed
            && ty.bits >= env.ptr_bits()
            && self.is_var_slice_bounded(v, env)
            && k <= Self::max_slice_len(env.ptr_bits());
        if safe_hi || safe_slice {
            Some((v.to_string(), k))
        } else {
            None
        }
    }

    /// Extracts `(a, b, k)` representing `a + b + k` ONLY when EVERY addition is
    /// proven overflow-free (`from_contract == true` OR safe upper bounds).
    fn extract_overflow_free_two_var_sum(
        &self,
        expr: &Expr,
        env: &dyn BceEnv,
        from_contract: bool,
    ) -> Option<(String, String, i128)> {
        let ExprKind::Binary {
            op: BinOp::Add,
            lhs,
            rhs,
        } = &expr.kind
        else {
            return None;
        };
        if !self.same_math(BinOp::Add, lhs, rhs, env) {
            return None;
        }
        let ty = self.expr_type_or_usize(expr, env);

        let vars_safe = |a: &str, b: &str, k: i128| -> bool {
            if env.const_int_val(a).is_some() || env.const_int_val(b).is_some() || k < 0 {
                return false;
            }
            if from_contract {
                // `requires` checks overflow on every `+`; just ensure both vars are non-negative.
                let a_nn = self.var_interval(a, env).is_some_and(|iv| iv.lo >= 0);
                let b_nn = self.var_interval(b, env).is_some_and(|iv| iv.lo >= 0);
                return a_nn && b_nn;
            }
            let a_iv = self.var_interval(a, env);
            let b_iv = self.var_interval(b, env);
            if let (Some(ai), Some(bi)) = (a_iv, b_iv) {
                if ai.lo >= 0
                    && bi.lo >= 0
                    && ai
                        .hi
                        .checked_add(bi.hi)
                        .and_then(|s| s.checked_add(k))
                        .is_some_and(|t| t <= ty.max_val())
                {
                    return true;
                }
            }
            // Two `isize::MAX`-bounded unsigned values satisfy `a + b <= 2 * isize::MAX = u64::MAX - 1`.
            // With constant `k > 0`, require `k == 0` OR one of them strictly tighter via interval!
            if !ty.signed
                && ty.bits >= env.ptr_bits()
                && k == 0
                && self.is_var_slice_bounded(a, env)
                && self.is_var_slice_bounded(b, env)
            {
                return true;
            }
            false
        };

        // Case 1: `a + b`
        if let (Some(a), Some(b)) = (Self::extract_ident(lhs), Self::extract_ident(rhs)) {
            if vars_safe(a, b, 0) {
                return Some((a.to_string(), b.to_string(), 0));
            }
        }
        // Case 2: `(a + k) + b` or `(a + b) + k`
        if let Some(b) = Self::extract_ident(rhs) {
            if let Some((a, k)) = self.extract_overflow_free_var_plus_const(lhs, env, from_contract) {
                if from_contract && self.var_interval(a.as_str(), env).is_some_and(|iv| iv.lo >= 0) && self.var_interval(b, env).is_some_and(|iv| iv.lo >= 0) {
                    return Some((a, b.to_string(), k));
                }
                if vars_safe(&a, b, k) {
                    return Some((a, b.to_string(), k));
                }
            }
        }
        if let Some(a) = Self::extract_ident(lhs) {
            if let Some((b, k)) = self.extract_overflow_free_var_plus_const(rhs, env, from_contract) {
                if from_contract && self.var_interval(a, env).is_some_and(|iv| iv.lo >= 0) && self.var_interval(b.as_str(), env).is_some_and(|iv| iv.lo >= 0) {
                    return Some((a.to_string(), b, k));
                }
                if vars_safe(a, &b, k) {
                    return Some((a.to_string(), b, k));
                }
            }
        }
        if let Some(k) = Self::extract_const_i128(rhs, env) {
            if let ExprKind::Binary {
                op: BinOp::Add,
                lhs: ll,
                rhs: lr,
            } = &lhs.kind
            {
                if let (Some(a), Some(b)) = (Self::extract_ident(ll), Self::extract_ident(lr)) {
                    if self.same_math(BinOp::Add, ll, lr, env) && vars_safe(a, b, k) {
                        return Some((a.to_string(), b.to_string(), k));
                    }
                }
            }
        }
        if let Some(k) = Self::extract_const_i128(lhs, env) {
            if let ExprKind::Binary {
                op: BinOp::Add,
                lhs: rl,
                rhs: rr,
            } = &rhs.kind
            {
                if let (Some(a), Some(b)) = (Self::extract_ident(rl), Self::extract_ident(rr)) {
                    if self.same_math(BinOp::Add, rl, rr, env) && vars_safe(a, b, k) {
                        return Some((a.to_string(), b.to_string(), k));
                    }
                }
            }
        }
        None
    }

    /// Record `lhs - rhs <= delta` (so `delta = 0` for `lhs <= rhs`, `delta = -1` for `lhs < rhs`).
    fn record_le_expr(
        &mut self,
        lhs: &Expr,
        rhs: &Expr,
        delta: i128,
        env: &dyn BceEnv,
        from_contract: bool,
    ) {
        // Special unconditional unsigned rule: `any_unsigned < var` => `var >= 1`
        // (even if `lhs` is an arbitrary expression that wrapped!).
        if delta == -1 {
            if let Some(rv) = Self::extract_ident(rhs) {
                if env.const_int_val(rv).is_none()
                    && self
                        .eval_interval(lhs, env)
                        .is_some_and(|li| li.lo >= 0)
                {
                    let lhs_lo = self.eval_interval(lhs, env).map_or(0, |li| li.lo);
                    if let Some(min_r) = lhs_lo.checked_add(1) {
                        if let Some(r_ty) = env.var_int_type(rv) {
                            if min_r <= r_ty.max_val() {
                                self.tighten_interval(
                                    rv,
                                    Interval {
                                        lo: min_r,
                                        hi: r_ty.max_val(),
                                    },
                                    env,
                                );
                            }
                        }
                    }
                }
            }
        }

        // 1. Interval tightening against constant or evaluated RHS/LHS bounds.
        if let Some(lv) = Self::extract_ident(lhs) {
            if env.const_int_val(lv).is_none() {
                if let Some(ri) = self.eval_interval(rhs, env) {
                    if let Some(hi) = ri.hi.checked_add(delta) {
                        if let Some(l_ty) = env.var_int_type(lv) {
                            if hi >= l_ty.min_val() {
                                self.tighten_interval(
                                    lv,
                                    Interval {
                                        lo: l_ty.min_val(),
                                        hi: hi.min(l_ty.max_val()),
                                    },
                                    env,
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Some(rv) = Self::extract_ident(rhs) {
            if env.const_int_val(rv).is_none() {
                if let Some(li) = self.eval_interval(lhs, env) {
                    if let Some(lo) = li.lo.checked_sub(delta) {
                        if let Some(r_ty) = env.var_int_type(rv) {
                            if lo <= r_ty.max_val() {
                                self.tighten_interval(
                                    rv,
                                    Interval {
                                        lo: lo.max(r_ty.min_val()),
                                        hi: r_ty.max_val(),
                                    },
                                    env,
                                );
                            }
                        }
                    }
                }
            }
        }

        // 2. Slice minimum length: `CONST <= s.len()` or `CONST < s.len()`
        if let Some(sl) = Self::extract_slice_len_name(rhs, env) {
            if let Some(li) = self.eval_interval(lhs, env) {
                if let Some(min_l) = li.lo.checked_sub(delta) {
                    if min_l > 0 && min_l <= u64::MAX as i128 {
                        if self.tighten_slice_min_len(sl, min_l as u64) {
                            self.propagate_lower_bound_from(
                                Atom::SliceLen(sl.to_string()),
                                min_l,
                                env,
                            );
                        }
                    }
                }
            }
        }

        // 3. Simple atom-to-atom difference: `lhs_atom - rhs_atom <= delta`.
        if let (Some(la), Some(ra)) = (
            self.extract_simple_atom(lhs, env),
            self.extract_simple_atom(rhs, env),
        ) {
            self.add_diff_le(la.clone(), ra.clone(), delta);
            // Also if `la` is `Var(v)` and `ra` is `SliceLen(s)`, `v` is slice-bounded.
            if let (Atom::Var(vn), Atom::SliceLen(_)) = (&la, &ra) {
                if delta <= 0 && self.var_interval(vn, env).is_some_and(|iv| iv.lo >= 0) {
                    self.bounded_by_slice.insert(vn.clone());
                }
            }
            return;
        }

        // 4. Shifted LHS: `(v + k) - rhs_atom <= delta` => `v - rhs_atom <= delta - k`
        //    ONLY when `v + k` is proven overflow-free!
        if let Some((v, k)) = self.extract_overflow_free_var_plus_const(lhs, env, from_contract) {
            if let Some(ra) = self.extract_simple_atom(rhs, env) {
                if let Some(eff_delta) = delta.checked_sub(k) {
                    self.add_diff_le(Atom::Var(v.clone()), ra.clone(), eff_delta);
                    if let Some(v_iv) = self.var_interval(&v, env) {
                        self.propagate_lower_bound_from(Atom::Var(v.clone()), v_iv.lo, env);
                    }
                    let rhs_hi = match &ra {
                        Atom::Var(un) => self.var_interval(un, env).map(|iv| iv.hi),
                        Atom::SliceLen(sl) => self.slice_exact_len.get(sl).map(|&l| l as i128),
                    };
                    if let (Some(rhi), Some(v_ty)) = (rhs_hi, env.var_int_type(&v)) {
                        if let Some(hi) = rhi.checked_add(eff_delta) {
                            if hi >= v_ty.min_val() {
                                self.tighten_interval(
                                    &v,
                                    Interval {
                                        lo: v_ty.min_val(),
                                        hi: hi.min(v_ty.max_val()),
                                    },
                                    env,
                                );
                            }
                        }
                    }
                    if matches!(ra, Atom::SliceLen(_))
                        || matches!(&ra, Atom::Var(u) if self.is_var_slice_bounded(u, env))
                    {
                        if eff_delta <= 0 && self.var_interval(&v, env).is_some_and(|iv| iv.lo >= 0) {
                            self.bounded_by_slice.insert(v.clone());
                        }
                    }
                }
            } else if let Some(rc) = Self::extract_const_i128(rhs, env) {
                // `v + k <= rc` (overflow-free) => `v <= rc - k + delta`
                if let Some(hi) = rc.checked_add(delta).and_then(|x| x.checked_sub(k)) {
                    if let Some(v_ty) = env.var_int_type(&v) {
                        if hi >= v_ty.min_val() {
                            self.tighten_interval(
                                &v,
                                Interval {
                                    lo: v_ty.min_val(),
                                    hi: hi.min(v_ty.max_val()),
                                },
                                env,
                            );
                        }
                    }
                }
            }
            return;
        }

        // 5. Shifted RHS: `lhs_atom - (v + k) <= delta` => `lhs_atom - v <= delta + k`
        //    (e.g. `i < start + 1`, or `p <= end - k` handled below).
        if let Some((v, k)) = self.extract_overflow_free_var_plus_const(rhs, env, from_contract) {
            if let Some(la) = self.extract_simple_atom(lhs, env) {
                if let Some(eff_delta) = delta.checked_add(k) {
                    self.add_diff_le(la, Atom::Var(v), eff_delta);
                }
            }
            return;
        }

        // 6. Two-variable overflow-free sum on LHS: `a + b + k <= rhs` (or `< rhs`)
        if let Some((a, b, k)) = self.extract_overflow_free_two_var_sum(lhs, env, from_contract) {
            // `a + b + k - rhs <= delta`  <=>  `a + b + (k - delta) <= rhs`
            if let Some(eff_off) = k.checked_sub(delta) {
                if let Some(ra) = self.extract_simple_atom(rhs, env) {
                    // Since `a >= 0`, `b >= 0`, `a + b + eff_off <= ra` also implies
                    // `a - ra <= -eff_off` and `b - ra <= -eff_off`!
                    if eff_off >= 0 {
                        self.add_diff_le(Atom::Var(a.clone()), ra.clone(), -eff_off);
                        self.add_diff_le(Atom::Var(b.clone()), ra.clone(), -eff_off);
                    }
                    self.add_sum_bound(a.clone(), b.clone(), eff_off, SumTarget::Atom(ra.clone()));
                    // If either `a` or `b` already has a known exact constant, specialize immediately!
                    if let Some(ai) = self.var_interval(&a, env) {
                        if ai.lo == ai.hi {
                            self.add_diff_le(Atom::Var(b.clone()), ra.clone(), -(ai.lo + eff_off));
                        }
                    }
                    if let Some(bi) = self.var_interval(&b, env) {
                        if bi.lo == bi.hi {
                            self.add_diff_le(Atom::Var(a.clone()), ra.clone(), -(bi.lo + eff_off));
                        }
                    }
                    return;
                } else if let Some(rc) = Self::extract_const_i128(rhs, env) {
                    if rc >= 0 && rc <= u64::MAX as i128 {
                        self.add_sum_bound(a, b, eff_off, SumTarget::Const(rc as u64));
                        return;
                    }
                }
            }
        }

        // 7. Casted variable comparison: `(x as usize) <= y` when cast is lossless!
        if let ExprKind::Cast { expr: inner, .. } = &lhs.kind {
            if let (Some(dst_ty), Some(src_iv), Some(iv_name)) = (
                env.expr_int_type(lhs),
                self.eval_interval(inner, env),
                Self::extract_ident(inner),
            ) {
                if src_iv.lo >= dst_ty.min_val() && src_iv.hi <= dst_ty.max_val() {
                    if let Some(ra) = self.extract_simple_atom(rhs, env) {
                        self.add_diff_le(Atom::Var(iv_name.to_string()), ra, delta);
                    }
                }
            }
        }
    }

    /// Record a `let name = init` binding, where `ty` is the new variable's integer type.
    /// `env` is the scope BEFORE the binding, because that is where `init` is worked out:
    /// in `let x: u8 = (x >> 4) as u8` the `x` on the right is the old one, with the old type.
    pub(crate) fn record_let(
        &mut self,
        name: &str,
        ty: Option<IntTypeInfo>,
        init: &Expr,
        env: &dyn BceEnv,
    ) {
        let snap = self.clone();
        self.invalidate_var(name);
        self.apply_binding_from_snap(name, ty, init, &snap, env);
    }

    /// Record an assignment `name <op>= rhs`.
    pub(crate) fn record_assign(
        &mut self,
        name: &str,
        op: AssignOp,
        rhs: &Expr,
        env: &dyn BceEnv,
    ) {
        let snap = self.clone();
        match op {
            AssignOp::Assign => {
                // Check self-update `name = name + k` or `name = name - k`
                if let ExprKind::Binary {
                    op: bop @ (BinOp::Add | BinOp::Sub),
                    lhs,
                    rhs: brhs,
                } = &rhs.kind
                {
                    if Self::extract_ident(lhs) == Some(name) {
                        if let Some(k) = Self::extract_const_i128(brhs, env) {
                            if k >= 0 {
                                let assign_op = if *bop == BinOp::Add {
                                    AssignOp::AddAssign
                                } else {
                                    AssignOp::SubAssign
                                };
                                self.apply_const_step_assign(name, assign_op, k, &snap, env);
                                return;
                            }
                        }
                    } else if *bop == BinOp::Add && Self::extract_ident(brhs) == Some(name) {
                        if let Some(k) = Self::extract_const_i128(lhs, env) {
                            if k >= 0 {
                                self.apply_const_step_assign(name, AssignOp::AddAssign, k, &snap, env);
                                return;
                            }
                        }
                    }
                }
                self.invalidate_var(name);
                self.apply_binding_from_snap(name, env.var_int_type(name), rhs, &snap, env);
            }
            AssignOp::AddAssign | AssignOp::SubAssign => {
                if let Some(k) = Self::extract_const_i128(rhs, env) {
                    if k >= 0 {
                        self.apply_const_step_assign(name, op, k, &snap, env);
                        return;
                    }
                }
                self.invalidate_var(name);
            }
            AssignOp::MulAssign | AssignOp::DivAssign => {
                self.invalidate_var(name);
            }
        }
    }

    fn apply_const_step_assign(
        &mut self,
        name: &str,
        op: AssignOp,
        k: i128,
        snap: &WuffsBceState,
        env: &dyn BceEnv,
    ) {
        self.invalidate_var(name);
        let Some(ty) = env.var_int_type(name) else {
            return;
        };
        let Some(prev_iv) = snap.var_interval(name, env) else {
            return;
        };
        let atom = Atom::Var(name.to_string());
        match op {
            AssignOp::AddAssign => {
                let no_overflow_iv = prev_iv
                    .hi
                    .checked_add(k)
                    .is_some_and(|h| h <= ty.max_val());
                let no_overflow_slice = !ty.signed
                    && ty.bits >= env.ptr_bits()
                    && snap.is_var_slice_bounded(name, env)
                    && k <= Self::max_slice_len(env.ptr_bits());
                if !no_overflow_iv && !no_overflow_slice {
                    return;
                }
                if let Some(lo) = prev_iv.lo.checked_add(k) {
                    let hi = prev_iv
                        .hi
                        .checked_add(k)
                        .map_or(ty.max_val(), |h| h.min(ty.max_val()));
                    if lo <= hi {
                        self.tighten_interval(name, Interval { lo, hi }, env);
                    }
                }
                if let Some(edges) = snap.diff_le.get(&atom) {
                    for (dst, &c) in edges {
                        if dst != &atom {
                            if let Some(nc) = c.checked_add(k) {
                                self.add_diff_le(atom.clone(), dst.clone(), nc);
                            }
                        }
                    }
                }
                for (src, edges) in &snap.diff_le {
                    if src != &atom {
                        if let Some(&c) = edges.get(&atom) {
                            if let Some(nc) = c.checked_sub(k) {
                                self.add_diff_le(src.clone(), atom.clone(), nc);
                            }
                        }
                    }
                }
            }
            AssignOp::SubAssign => {
                // Must prove no underflow: `prev_iv.lo - k >= ty.min_val()`.
                let no_underflow = prev_iv
                    .lo
                    .checked_sub(k)
                    .is_some_and(|l| l >= ty.min_val());
                if !no_underflow {
                    return;
                }
                let lo = prev_iv.lo - k;
                let hi = (prev_iv.hi - k).max(lo);
                self.tighten_interval(name, Interval { lo, hi }, env);
                if snap.is_var_slice_bounded(name, env) && lo >= 0 {
                    self.bounded_by_slice.insert(name.to_string());
                }
                if let Some(edges) = snap.diff_le.get(&atom) {
                    for (dst, &c) in edges {
                        if dst != &atom {
                            if let Some(nc) = c.checked_sub(k) {
                                self.add_diff_le(atom.clone(), dst.clone(), nc);
                            }
                        }
                    }
                }
                for (src, edges) in &snap.diff_le {
                    if src != &atom {
                        if let Some(&c) = edges.get(&atom) {
                            if let Some(nc) = c.checked_add(k) {
                                self.add_diff_le(src.clone(), atom.clone(), nc);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn apply_binding_from_snap(
        &mut self,
        name: &str,
        ty: Option<IntTypeInfo>,
        init: &Expr,
        snap: &WuffsBceState,
        env: &dyn BceEnv,
    ) {
        let after = Rebound { env, name, ty };
        // 1. Slice allocation `alloc<T>(size)`
        if let ExprKind::Alloc { size, .. } = &init.kind {
            if !snap.is_list_len(size, env) {
                return;
            }
            if let Some(sz_iv) = snap.eval_interval(size, env) {
                if sz_iv.lo > 0 && sz_iv.lo <= u64::MAX as i128 {
                    if self.tighten_slice_min_len(name, sz_iv.lo as u64) {
                        self.propagate_lower_bound_from(
                            Atom::SliceLen(name.to_string()),
                            sz_iv.lo,
                            &after,
                        );
                    }
                }
                if sz_iv.lo == sz_iv.hi && sz_iv.lo >= 0 && sz_iv.lo <= u64::MAX as i128 {
                    self.set_slice_exact_len(name, sz_iv.lo as u64);
                }
            }
            if let Some(sz_var) = Self::extract_ident(size) {
                if env.const_int_val(sz_var).is_none() && sz_var != name {
                    let va = Atom::Var(sz_var.to_string());
                    let sa = Atom::SliceLen(name.to_string());
                    self.add_diff_le(va.clone(), sa.clone(), 0);
                    self.add_diff_le(sa, va, 0);
                }
            } else if let Some((v, k)) = snap.extract_overflow_free_var_plus_const(size, env, false)
            {
                if v != name {
                    let va = Atom::Var(v);
                    let sa = Atom::SliceLen(name.to_string());
                    self.add_diff_le(va.clone(), sa.clone(), -k);
                    self.add_diff_le(sa, va, k);
                }
            }
            return;
        }

        // 2. Interval of `init`. A value that doesn't fit the new type is changed on the way in,
        //    so then nothing below is true of `name` either.
        let (Some(ty), Some(iv)) = (ty, snap.eval_interval(init, env)) else {
            return;
        };
        if !iv.fits(ty) {
            return;
        }
        self.tighten_interval(name, iv, &after);

        let self_atom = Atom::Var(name.to_string());

        // 3. Direct variable / slice-len copy: `let y = x` or `let y = s.len()`
        if let Some(sl) = Self::extract_slice_len_name(init, env) {
            let sa = Atom::SliceLen(sl.to_string());
            self.add_diff_le(self_atom.clone(), sa.clone(), 0);
            self.add_diff_le(sa, self_atom, 0);
            self.bounded_by_slice.insert(name.to_string());
            return;
        }
        if let Some(src_v) = Self::extract_ident(init) {
            if src_v != name && snap.extract_simple_atom(init, env).is_some() {
                let va = Atom::Var(src_v.to_string());
                self.add_diff_le(self_atom.clone(), va.clone(), 0);
                self.add_diff_le(va, self_atom, 0);
                if snap.is_var_slice_bounded(src_v, env) {
                    self.bounded_by_slice.insert(name.to_string());
                }
                return;
            }
        }

        // 4. Lossless cast `let y = x as usize`
        if let ExprKind::Cast { expr: inner, .. } = &init.kind {
            if let (Some(dst_ty), Some(src_iv), Some(src_v)) = (
                env.expr_int_type(init),
                snap.eval_interval(inner, env),
                Self::extract_ident(inner),
            ) {
                if src_v != name
                    && env.const_int_val(src_v).is_none()
                    && src_iv.lo >= dst_ty.min_val()
                    && src_iv.hi <= dst_ty.max_val()
                {
                    let va = Atom::Var(src_v.to_string());
                    self.add_diff_le(self_atom.clone(), va.clone(), 0);
                    self.add_diff_le(va, self_atom, 0);
                    if src_iv.lo >= 0 && snap.is_var_slice_bounded(src_v, env) {
                        self.bounded_by_slice.insert(name.to_string());
                    }
                    return;
                }
            }
        }

        // 5. Conditional min/clamp `let m = if cond { e1 } else { e2 }`
        if let ExprKind::If {
            cond,
            then_block,
            else_branch: Some(ElseBranch::Block(eb)),
        } = &init.kind
        {
            if let (Some(te), Some(ee)) = (
                Self::single_tail_expr(then_block),
                Self::single_tail_expr(eb),
            ) {
                let mut ts = snap.clone();
                ts.record_cond(cond, env);
                let mut ts_bound = ts.clone();
                ts_bound.invalidate_var(name);
                ts_bound.apply_binding_from_snap(name, Some(ty), te, &ts, env);

                let mut es = snap.clone();
                es.record_negated_cond(cond, env);
                let mut es_bound = es.clone();
                es_bound.invalidate_var(name);
                es_bound.apply_binding_from_snap(name, Some(ty), ee, &es, env);

                // Extract joined facts about `name` only!
                if let (Some(ia), Some(ib)) = (
                    ts_bound.intervals.get(name).copied(),
                    es_bound.intervals.get(name).copied(),
                ) {
                    self.tighten_interval(name, ia.join(ib), &after);
                }
                if let Some(edges_t) = ts_bound.diff_le.get(&self_atom) {
                    for (dst, &ct) in edges_t {
                        if let Some(ce) = es_bound.query_diff_le(&self_atom, dst) {
                            self.add_diff_le(self_atom.clone(), dst.clone(), ct.max(ce));
                        }
                    }
                }
                if let Some(edges_e) = es_bound.diff_le.get(&self_atom) {
                    for (dst, &ce) in edges_e {
                        if let Some(ct) = ts_bound.query_diff_le(&self_atom, dst) {
                            self.add_diff_le(self_atom.clone(), dst.clone(), ct.max(ce));
                        }
                    }
                }
                if ts_bound.bounded_by_slice.contains(name)
                    && es_bound.bounded_by_slice.contains(name)
                {
                    self.bounded_by_slice.insert(name.to_string());
                }
                return;
            }
        }

        // 6. Binary expression bindings
        if let ExprKind::Binary { op, lhs, rhs } = &init.kind {
            if !snap.same_math(*op, lhs, rhs, env) {
                return;
            }
            match op {
                BinOp::Add => {
                    // `let y = x + k` (overflow-free)
                    if let Some((v, k)) = snap.extract_overflow_free_var_plus_const(init, env, false)
                    {
                        if v != name {
                            let va = Atom::Var(v.clone());
                            self.add_diff_le(self_atom.clone(), va.clone(), k);
                            self.add_diff_le(va.clone(), self_atom.clone(), -k);
                            // Also propagate `v - dst <= c` => `y - dst <= c + k`
                            if let Some(edges) = snap.diff_le.get(&va) {
                                for (dst, &c) in edges {
                                    if dst != &self_atom {
                                        if let Some(nc) = c.checked_add(k) {
                                            self.add_diff_le(self_atom.clone(), dst.clone(), nc);
                                        }
                                    }
                                }
                            }
                            return;
                        }
                    }
                    // `let y = a + b` where a, b are non-negative vars and a + b is overflow-free
                    if let Some((a, b, k)) =
                        snap.extract_overflow_free_two_var_sum(init, env, false)
                    {
                        if a != name && b != name {
                            // Propagate any sum_bound `(a, b, off, target)` into `y - target <= k - off`!
                            let (ca, cb) = if a <= b {
                                (a.as_str(), b.as_str())
                            } else {
                                (b.as_str(), a.as_str())
                            };
                            for sb in &snap.sum_bounds {
                                if sb.a == ca && sb.b == cb {
                                    if let Some(d) = k.checked_sub(sb.offset) {
                                        if let SumTarget::Atom(t_atom) = &sb.target {
                                            self.add_diff_le(self_atom.clone(), t_atom.clone(), d);
                                        }
                                    }
                                }
                            }
                            // Also if `b` has a finite upper bound `hi_b` and `a` has diff edges:
                            if let Some(bi) = snap.var_interval(&b, env) {
                                if bi.lo >= 0 && bi.hi <= Self::max_slice_len(env.ptr_bits()) {
                                    if let Some(edges) = snap.diff_le.get(&Atom::Var(a.clone())) {
                                        for (dst, &c) in edges {
                                            if dst != &self_atom {
                                                if let Some(nc) =
                                                    c.checked_add(bi.hi).and_then(|x| x.checked_add(k))
                                                {
                                                    self.add_diff_le(
                                                        self_atom.clone(),
                                                        dst.clone(),
                                                        nc,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ai) = snap.var_interval(&a, env) {
                                if ai.lo >= 0 && ai.hi <= Self::max_slice_len(env.ptr_bits()) {
                                    if let Some(edges) = snap.diff_le.get(&Atom::Var(b.clone())) {
                                        for (dst, &c) in edges {
                                            if dst != &self_atom {
                                                if let Some(nc) =
                                                    c.checked_add(ai.hi).and_then(|x| x.checked_add(k))
                                                {
                                                    self.add_diff_le(
                                                        self_atom.clone(),
                                                        dst.clone(),
                                                        nc,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                BinOp::Sub => {
                    // `let y = x - k` (underflow-free)
                    if let (Some(v), Some(k)) =
                        (Self::extract_ident(lhs), Self::extract_const_i128(rhs, env))
                    {
                        if v != name && k >= 0 {
                            let ty = snap.expr_type_or_usize(init, env);
                            if snap
                                .var_interval(v, env)
                                .is_some_and(|iv| iv.lo.checked_sub(k).is_some_and(|l| l >= ty.min_val()))
                            {
                                let va = Atom::Var(v.to_string());
                                self.add_diff_le(self_atom.clone(), va.clone(), -k);
                                self.add_diff_le(va, self_atom.clone(), k);
                                if snap.is_var_slice_bounded(v, env)
                                    && snap.var_interval(v, env).is_some_and(|iv| iv.lo >= k)
                                {
                                    self.bounded_by_slice.insert(name.to_string());
                                }
                                return;
                            }
                        }
                    }
                    // `let y = a - b` where `b <= a` (no underflow!) => `b + y <= a` AND `y <= a`!
                    if let (Some(a_atom), Some(b_var)) = (
                        snap.extract_simple_atom(lhs, env),
                        Self::extract_ident(rhs),
                    ) {
                        if b_var != name
                            && a_atom.var_name() != name
                            && env.const_int_val(b_var).is_none()
                            && snap.var_interval(b_var, env).is_some_and(|iv| iv.lo >= 0)
                        {
                            let b_atom = Atom::Var(b_var.to_string());
                            let no_underflow = snap
                                .query_diff_le(&b_atom, &a_atom)
                                .is_some_and(|d| d <= 0);
                            if no_underflow {
                                self.add_diff_le(self_atom.clone(), a_atom.clone(), 0);
                                self.add_sum_bound(
                                    b_var.to_string(),
                                    name.to_string(),
                                    0,
                                    SumTarget::Atom(a_atom),
                                );
                                return;
                            }
                        }
                    }
                    // `let rem = len - (pos + k)` where `pos + k <= len` => `pos + rem + k <= len`!
                    if let (Some(a_atom), Some((p_var, k))) = (
                        snap.extract_simple_atom(lhs, env),
                        snap.extract_overflow_free_var_plus_const(rhs, env, false),
                    ) {
                        if p_var != name
                            && a_atom.var_name() != name
                            && snap.var_interval(&p_var, env).is_some_and(|iv| iv.lo >= 0)
                        {
                            let p_atom = Atom::Var(p_var.clone());
                            let no_underflow = snap
                                .query_diff_le(&p_atom, &a_atom)
                                .is_some_and(|d| d <= -k);
                            if no_underflow {
                                self.add_diff_le(self_atom.clone(), a_atom.clone(), -k);
                                self.add_sum_bound(
                                    p_var,
                                    name.to_string(),
                                    k,
                                    SumTarget::Atom(a_atom),
                                );
                                return;
                            }
                        }
                    }
                }
                BinOp::BitAnd => {
                    // `let slot = x & mask` where `mask` is non-negative var => `slot <= mask`!
                    let mask_var = [lhs.as_ref(), rhs.as_ref()]
                        .into_iter()
                        .filter_map(Self::extract_ident)
                        .find(|&v| {
                            v != name
                                && env.const_int_val(v).is_none()
                                && snap.var_interval(v, env).is_some_and(|iv| iv.lo >= 0)
                        });
                    if let Some(mv) = mask_var {
                        self.add_diff_le(self_atom, Atom::Var(mv.to_string()), 0);
                    }
                }
                BinOp::Rem => {
                    // `let y = x % d` (non-negative `x`, `d`) => `y < d` (`y - d <= -1`), since `% 0` traps.
                    if snap.eval_interval(lhs, env).is_some_and(|iv| iv.lo >= 0) {
                        if let Some(da) = snap.extract_simple_atom(rhs, env) {
                            if da.var_name() != name && snap.is_nonneg_atom(&da, env) {
                                self.add_diff_le(self_atom, da, -1);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Record loop induction variable bounds for `for var in start..end` / `start..=end`.
    pub(crate) fn record_for_loop(
        &mut self,
        var: &str,
        start: &Expr,
        end: &Expr,
        inclusive: bool,
        var_ty: IntTypeInfo,
        body_mutated: &HashSet<String>,
        env: &dyn BceEnv,
    ) {
        self.invalidate_var(var);
        if body_mutated.contains(var) {
            return;
        }
        let s_iv = self.eval_interval(start, env);
        let e_iv = self.eval_interval(end, env);
        let lo = s_iv
            .map(|iv| iv.lo.max(var_ty.min_val()))
            .unwrap_or_else(|| var_ty.min_val());
        let hi = e_iv
            .and_then(|iv| {
                let raw_hi = if inclusive { iv.hi } else { iv.hi.checked_sub(1)? };
                Some(raw_hi.min(var_ty.max_val()))
            })
            .unwrap_or_else(|| var_ty.max_val());
        if lo <= hi {
            // `var` isn't bound yet.
            let after = Rebound {
                env,
                name: var,
                ty: Some(var_ty),
            };
            self.tighten_interval(var, Interval { lo, hi }, &after);
        }

        let va = Atom::Var(var.to_string());
        let delta = if inclusive { 0 } else { -1 };

        // Upper symbolic bound from `end`
        if let Some(ea) = self.extract_simple_atom(end, env) {
            if !body_mutated.contains(ea.var_name()) {
                self.add_diff_le(va.clone(), ea.clone(), delta);
                if lo >= 0
                    && (matches!(ea, Atom::SliceLen(_))
                        || matches!(&ea, Atom::Var(u) if self.is_var_slice_bounded(u, env)))
                {
                    self.bounded_by_slice.insert(var.to_string());
                }
            }
        } else if let ExprKind::Binary {
            op: BinOp::Sub,
            lhs,
            rhs,
        } = &end.kind
        {
            // `for i in 0..(n - k)` where `n - k` is underflow-free
            if let (Some(na), Some(k)) = (
                self.extract_simple_atom(lhs, env),
                Self::extract_const_i128(rhs, env),
            ) {
                if !body_mutated.contains(na.var_name()) && k > 0 {
                    let non_underflow = match &na {
                        Atom::SliceLen(sl) => self
                            .slice_min_len
                            .get(sl)
                            .is_some_and(|&ml| (ml as i128) >= k),
                        Atom::Var(vn) => self.var_interval(vn, env).is_some_and(|iv| iv.lo >= k),
                    };
                    if non_underflow {
                        self.add_diff_le(va.clone(), na, delta - k);
                    }
                }
            }
        }

        // Lower symbolic bound from `start`
        if let Some(sa) = self.extract_simple_atom(start, env) {
            if !body_mutated.contains(sa.var_name()) {
                self.add_diff_le(sa, va, 0);
            }
        }
    }

    /// Compute `(header_state, after_loop_state)` for `while cond { body }`.
    /// Invalidates all `loop_mutated` variables EXCEPT provably sound inductive
    /// monotonic invariants (zero wraparound/underflow).
    pub(crate) fn prepare_while_loop(
        &self,
        cond: &Expr,
        body: &Block,
        loop_mutated: &HashSet<String>,
        env: &dyn BceEnv,
    ) -> (WuffsBceState, WuffsBceState) {
        let mut header = self.clone();
        for mv in loop_mutated {
            header.invalidate_var(mv);
        }

        let mut cond_conjuncts = Vec::new();
        Self::collect_and_conjuncts(cond, &mut cond_conjuncts);
        // A guard only holds a counter back if it compares the numbers the maths does.
        cond_conjuncts.retain(|c| match &c.kind {
            ExprKind::Binary { op, lhs, rhs } => {
                header.same_math(*op, lhs, rhs, env)
                    && [lhs, rhs].into_iter().all(|side| match &side.kind {
                        ExprKind::Binary { op, lhs, rhs } => header.same_math(*op, lhs, rhs, env),
                        _ => true,
                    })
            }
            _ => false,
        });

        for mv in loop_mutated {
            let Some(ty) = env.var_int_type(mv) else {
                continue;
            };
            if ty.signed {
                continue;
            }
            let Some(step_kind) = Self::analyze_monotonic_loop_var(mv, cond, body, env) else {
                continue;
            };
            let Some(pre_iv) = self.var_interval(mv, env) else {
                continue;
            };

            match step_kind {
                MonotonicStep::Up { max_step } => {
                    // Check if `cond` bounds `mv` tightly enough that `mv + max_step` cannot wrap!
                    let mut guard_bound: Option<(Option<Atom>, Option<i128>, i128)> = None;
                    for c in &cond_conjuncts {
                        if let Some(gb) = Self::extract_upper_guard_for_var(mv, c, loop_mutated, env)
                        {
                            guard_bound = Some(gb);
                            break;
                        }
                    }
                    let Some((lim_atom_opt, lim_const_opt, margin)) = guard_bound else {
                        continue;
                    };
                    // `margin` is `k` in `mv + k <= lim` (or `k + 1` in `mv + k < lim`), always >= 1.
                    if let Some(lim_c) = lim_const_opt {
                        // `mv + margin <= lim_c` (or `mv <= lim_c - margin`)
                        let max_in_body = lim_c - margin;
                        if max_in_body >= 0
                            && max_in_body
                                .checked_add(max_step)
                                .is_some_and(|n| n <= ty.max_val())
                            && pre_iv.hi <= max_in_body.saturating_add(max_step)
                        {
                            // Inductive invariant: `mv >= pre_iv.lo` and `mv <= max_in_body + max_step` (no wrap!)
                            let inv_hi = (max_in_body + max_step).min(ty.max_val());
                            if pre_iv.lo <= inv_hi {
                                header.tighten_interval(
                                    mv,
                                    Interval {
                                        lo: pre_iv.lo,
                                        hi: inv_hi,
                                    },
                                    env,
                                );
                            }
                        }
                    } else if let Some(lim_atom) = lim_atom_opt {
                        // Need `lim_atom <= isize::MAX` AND `pre_loop: mv <= lim_atom` AND `max_step <= margin`!
                        let lim_bounded = match &lim_atom {
                            Atom::SliceLen(_) => true,
                            Atom::Var(un) => self.is_var_slice_bounded(un, env),
                        };
                        let pre_le_lim = pre_iv.hi == 0
                            || self
                                .query_diff_le(&Atom::Var(mv.clone()), &lim_atom)
                                .is_some_and(|d| d <= 0);
                        if lim_bounded && pre_le_lim && max_step <= margin {
                            // 100% sound inductive invariant:
                            // Base: `mv <= lim_atom <= isize::MAX`.
                            // Step: guard `mv + margin <= lim_atom` cannot wrap because `mv <= isize::MAX`;
                            //       body increments `mv` by `<= max_step <= margin`, so `mv_next <= lim_atom`!
                            // Therefore `pre_iv.lo <= mv <= lim_atom <= isize::MAX` holds at EVERY header!
                            // Also every symbolic lower bound `src - mv <= c` (for loop-invariant `src`)
                            // stays invariant because `mv` only increases without wrapping!
                            let lim_hi = match &lim_atom {
                                Atom::SliceLen(sl) => self
                                    .slice_exact_len
                                    .get(sl)
                                    .map(|&l| l as i128)
                                    .unwrap_or_else(|| Self::max_slice_len(env.ptr_bits())),
                                Atom::Var(un) => self
                                    .var_interval(un, env)
                                    .map(|iv| iv.hi)
                                    .unwrap_or_else(|| Self::max_slice_len(env.ptr_bits())),
                            }
                            .min(Self::max_slice_len(env.ptr_bits()));
                            header.add_diff_le(Atom::Var(mv.clone()), lim_atom, 0);
                            header.bounded_by_slice.insert(mv.clone());
                            for (src, edges) in &self.diff_le {
                                if !loop_mutated.contains(src.var_name()) {
                                    if let Some(&c) = edges.get(&Atom::Var(mv.clone())) {
                                        header.add_diff_le(src.clone(), Atom::Var(mv.clone()), c);
                                    }
                                }
                            }
                            if pre_iv.lo <= lim_hi {
                                header.tighten_interval(
                                    mv,
                                    Interval {
                                        lo: pre_iv.lo,
                                        hi: lim_hi,
                                    },
                                    env,
                                );
                            }
                        } else if lim_bounded
                            && pre_le_lim
                            && margin >= 1
                            && max_step <= 64
                        {
                            // Even if `max_step > margin` (e.g., `while p < lim { p += 2 }`),
                            // `p < lim <= isize::MAX` implies `p_next <= isize::MAX + 64 < u64::MAX`,
                            // so `p` can NEVER wrap around to `0`! Thus `p >= pre_iv.lo` AND every
                            // symbolic lower bound `src - p <= c` (loop-invariant `src`) is invariant!
                            for (src, edges) in &self.diff_le {
                                if !loop_mutated.contains(src.var_name()) {
                                    if let Some(&c) = edges.get(&Atom::Var(mv.clone())) {
                                        header.add_diff_le(src.clone(), Atom::Var(mv.clone()), c);
                                    }
                                }
                            }
                            if pre_iv.lo > 0 {
                                header.tighten_interval(
                                    mv,
                                    Interval {
                                        lo: pre_iv.lo,
                                        hi: ty.max_val(),
                                    },
                                    env,
                                );
                            }
                        }
                    }
                }
                MonotonicStep::Down { max_step } => {
                    // Check if `cond` guarantees `mv >= guard_lo >= max_step` so `mv - step` cannot underflow!
                    let mut guard_lo: i128 = 0;
                    for c in &cond_conjuncts {
                        if let Some(gl) = Self::extract_lower_guard_for_var(mv, c, env) {
                            guard_lo = guard_lo.max(gl);
                        }
                    }
                    if guard_lo >= max_step {
                        // 100% sound inductive invariant: `mv` ONLY decreases without underflow,
                        // so every pre-loop upper bound on `mv` stays valid!
                        header.tighten_interval(
                            mv,
                            Interval {
                                lo: 0,
                                hi: pre_iv.hi,
                            },
                            env,
                        );
                        if self.is_var_slice_bounded(mv, env) {
                            header.bounded_by_slice.insert(mv.clone());
                        }
                        if let Some(edges) = self.diff_le.get(&Atom::Var(mv.clone())) {
                            for (dst, &c) in edges {
                                if !loop_mutated.contains(dst.var_name()) {
                                    header.add_diff_le(Atom::Var(mv.clone()), dst.clone(), c);
                                }
                            }
                        }
                    }
                }
            }
        }

        let after = header.clone();
        (header, after)
    }

    fn collect_and_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
        if let ExprKind::Binary {
            op: BinOp::AndAnd,
            lhs,
            rhs,
        } = &expr.kind
        {
            Self::collect_and_conjuncts(lhs, out);
            Self::collect_and_conjuncts(rhs, out);
        } else {
            out.push(expr);
        }
    }

    /// Extracts `(lim_atom, lim_const, margin)` from a guard ensuring `var + margin <= lim`
    /// where `margin >= 1` (`var < lim` => `margin = 1`; `var + k <= lim` => `margin = k`;
    /// `var + k < lim` => `margin = k + 1`; `var <= C` => `lim_const = C + 1, margin = 1`).
    fn extract_upper_guard_for_var(
        var: &str,
        cond: &Expr,
        loop_mutated: &HashSet<String>,
        env: &dyn BceEnv,
    ) -> Option<(Option<Atom>, Option<i128>, i128)> {
        let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
            return None;
        };
        let (l_expr, r_expr, strict) = match op {
            BinOp::Lt => (lhs.as_ref(), rhs.as_ref(), true),
            BinOp::Le => (lhs.as_ref(), rhs.as_ref(), false),
            BinOp::Gt => (rhs.as_ref(), lhs.as_ref(), true),
            BinOp::Ge => (rhs.as_ref(), lhs.as_ref(), false),
            _ => return None,
        };

        let (k, is_var) = if Self::extract_ident(l_expr) == Some(var) {
            (0i128, true)
        } else if let ExprKind::Binary {
            op: BinOp::Add,
            lhs: al,
            rhs: ar,
        } = &l_expr.kind
        {
            if Self::extract_ident(al) == Some(var) {
                if let Some(kv) = Self::extract_const_i128(ar, env) {
                    (kv, kv >= 0)
                } else {
                    (0, false)
                }
            } else if Self::extract_ident(ar) == Some(var) {
                if let Some(kv) = Self::extract_const_i128(al, env) {
                    (kv, kv >= 0)
                } else {
                    (0, false)
                }
            } else {
                (0, false)
            }
        } else {
            (0, false)
        };
        if !is_var {
            return None;
        }

        let margin = if strict { k.checked_add(1)? } else { k };
        if let Some(rc) = Self::extract_const_i128(r_expr, env) {
            if margin == 0 {
                // `var <= rc` => `var + 1 <= rc + 1`
                return Some((None, rc.checked_add(1), 1));
            }
            return Some((None, Some(rc), margin));
        }
        if margin <= 0 {
            return None;
        }
        if let Some(sl) = Self::extract_slice_len_name(r_expr, env) {
            if !loop_mutated.contains(sl) {
                return Some((Some(Atom::SliceLen(sl.to_string())), None, margin));
            }
        } else if let Some(rv) = Self::extract_ident(r_expr) {
            if !loop_mutated.contains(rv) && env.const_int_val(rv).is_none() {
                return Some((Some(Atom::Var(rv.to_string())), None, margin));
            }
        }
        None
    }

    /// Extracts constant lower bound `var >= guard_lo` from a guard like `var > p` (`guard_lo = 1`)
    /// or `var > 257` (`guard_lo = 258`) or `var >= 4` (`guard_lo = 4`).
    fn extract_lower_guard_for_var(var: &str, cond: &Expr, env: &dyn BceEnv) -> Option<i128> {
        let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
            return None;
        };
        let (l_expr, r_expr, strict) = match op {
            BinOp::Gt => (lhs.as_ref(), rhs.as_ref(), true),
            BinOp::Ge => (lhs.as_ref(), rhs.as_ref(), false),
            BinOp::Lt => (rhs.as_ref(), lhs.as_ref(), true),
            BinOp::Le => (rhs.as_ref(), lhs.as_ref(), false),
            _ => return None,
        };
        if Self::extract_ident(l_expr) != Some(var) {
            return None;
        }
        if let Some(rc) = Self::extract_const_i128(r_expr, env) {
            return if strict { rc.checked_add(1) } else { Some(rc) };
        }
        // Any unsigned RHS `r_expr` is `>= 0`, so `var > r_expr` ALWAYS implies `var >= 1`!
        if strict {
            let rhs_unsigned = env
                .expr_int_type(r_expr)
                .is_some_and(|t| !t.signed)
                || Self::extract_ident(r_expr)
                    .and_then(|n| env.var_int_type(n))
                    .is_some_and(|t| !t.signed);
            if rhs_unsigned {
                return Some(1);
            }
        }
        None
    }

    /// Inspects every mutation of `var` inside `cond` and `body`.
    /// Succeeds ONLY if `var` is never taken by `&mut`, never shadowed, never mutated in `cond`,
    /// and every assignment in `body` is a constant upward step (`+= k` / `= var + k`)
    /// OR every assignment is a constant downward step (`-= k` / `= var - k`).
    /// Returns the conservative sum of all constant steps in the body (upper bound on
    /// per-iteration delta).
    fn analyze_monotonic_loop_var(
        var: &str,
        cond: &Expr,
        body: &Block,
        env: &dyn BceEnv,
    ) -> Option<MonotonicStep> {
        let mut acc = MonotonicScan::default();
        acc.scan_expr(var, cond, env, true);
        if acc.invalid {
            return None;
        }
        acc.scan_block(var, body, env, false);
        if acc.invalid {
            return None;
        }
        match (acc.up_total > 0, acc.down_total > 0) {
            (true, false) => Some(MonotonicStep::Up {
                max_step: acc.up_total,
            }),
            (false, true) => Some(MonotonicStep::Down {
                max_step: acc.down_total,
            }),
            _ => None,
        }
    }

    // ------------------------------------------------------------------------
    // Proof Query Engine (Fail-Closed)
    // ------------------------------------------------------------------------

    /// Prove `0 <= idx_expr` AND `idx_expr + width <= const_len` with zero overflow/underflow.
    pub(crate) fn prove_const_window(
        &self,
        idx_expr: &Expr,
        width: u64,
        const_len: u64,
        env: &dyn BceEnv,
    ) -> bool {
        if width == 0 || width > const_len {
            return false;
        }
        if let Some(iv) = self.eval_interval(idx_expr, env) {
            if iv.lo >= 0 {
                if let Some(end) = iv.hi.checked_add(width as i128) {
                    if end <= const_len as i128 {
                        return true;
                    }
                }
            }
        }
        // Check affine sum bounds targeting a constant <= const_len
        if let Some(term) = self.extract_checked_affine(idx_expr, env) {
            if self.prove_affine_le_const(&term, width as i128, const_len as i128, env) {
                return true;
            }
        }
        false
    }

    /// Prove `0 <= idx_expr` AND `idx_expr + width <= slice_name.len()` with zero overflow/underflow.
    pub(crate) fn prove_slice_window(
        &self,
        slice_name: &str,
        idx_expr: &Expr,
        width: u64,
        env: &dyn BceEnv,
    ) -> bool {
        // `s[({ s = b; k }) % s.len]` is below the length of the new `s`, and reads the old one.
        if width == 0 || self.aliased.contains(slice_name) {
            return false;
        }
        let w = width as i128;

        // Fast path 1: constant interval against `slice_min_len`
        if let Some(&min_len) = self.slice_min_len.get(slice_name) {
            if self.prove_const_window(idx_expr, width, min_len, env) {
                return true;
            }
        }

        let target = Atom::SliceLen(slice_name.to_string());

        // Fast path 2: `x % slice.len` or `x % n` where `n <= slice.len` (width == 1)
        if width == 1 {
            if let ExprKind::Binary {
                op: BinOp::Rem,
                lhs,
                rhs,
            } = &idx_expr.kind
            {
                if self.same_math(BinOp::Rem, lhs, rhs, env)
                    && self.eval_interval(lhs, env).is_some_and(|iv| iv.lo >= 0) {
                    if let Some(da) = self.extract_simple_atom(rhs, env) {
                        if self.is_nonneg_atom(&da, env)
                            && self.query_diff_le(&da, &target).is_some_and(|d| d <= 0)
                        {
                            return true;
                        }
                    }
                }
            }
            // `x & mask_var` where `0 <= mask_var < slice.len`
            if let ExprKind::Binary {
                op: BinOp::BitAnd,
                lhs,
                rhs,
            } = &idx_expr.kind
            {
                let math = self.same_math(BinOp::BitAnd, lhs, rhs, env);
                for side in [lhs.as_ref(), rhs.as_ref()] {
                    if let Some(ma) = self.extract_simple_atom(side, env) {
                        if math
                            && self.is_nonneg_atom(&ma, env)
                            && self.query_diff_le(&ma, &target).is_some_and(|d| d <= -1)
                        {
                            return true;
                        }
                    }
                }
            }
        }

        // General path: extract overflow/underflow-free affine decomposition of `idx_expr`
        let Some(term) = self.extract_checked_affine(idx_expr, env) else {
            return false;
        };
        self.prove_affine_le_target(&term, w, &target, slice_name, env)
    }

    fn prove_affine_le_const(
        &self,
        term: &AffineTerm,
        width: i128,
        const_len: i128,
        env: &dyn BceEnv,
    ) -> bool {
        let Some(need) = term.const_off.checked_add(width) else {
            return false;
        };
        match term.vars.as_slice() {
            [] => term.const_off >= 0 && need <= const_len,
            [v] => {
                if let Some(iv) = self.var_interval(v, env) {
                    if iv.lo.checked_add(term.const_off).is_some_and(|l| l >= 0)
                        && iv.hi.checked_add(need).is_some_and(|h| h <= const_len)
                    {
                        return true;
                    }
                }
                false
            }
            [a, b] => {
                // Direct interval check
                if let (Some(ai), Some(bi)) = (self.var_interval(a, env), self.var_interval(b, env)) {
                    let lo_ok = ai
                        .lo
                        .checked_add(bi.lo)
                        .and_then(|s| s.checked_add(term.const_off))
                        .is_some_and(|l| l >= 0);
                    let hi_ok = ai
                        .hi
                        .checked_add(bi.hi)
                        .and_then(|s| s.checked_add(need))
                        .is_some_and(|h| h <= const_len);
                    if lo_ok && hi_ok {
                        return true;
                    }
                }
                // Check against `SumBound` targeting a constant `<= const_len`
                for sb in &self.sum_bounds {
                    let SumTarget::Const(tc) = sb.target else {
                        continue;
                    };
                    if (tc as i128) > const_len {
                        continue;
                    }
                    let slack = const_len - (tc as i128);
                    if self.sum_bound_implies_pair(sb, a, b, need - slack) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn prove_affine_le_target(
        &self,
        term: &AffineTerm,
        width: i128,
        target: &Atom,
        slice_name: &str,
        env: &dyn BceEnv,
    ) -> bool {
        let Some(need) = term.const_off.checked_add(width) else {
            return false;
        };
        let min_len_opt = self.slice_min_len.get(slice_name).copied().map(|v| v as i128);

        match term.vars.as_slice() {
            [] => {
                term.const_off >= 0 && min_len_opt.is_some_and(|ml| need <= ml)
            }
            [v] => {
                // Must ensure `v + const_off >= 0` (already guaranteed by `extract_checked_affine`,
                // double-check here for defense-in-depth).
                let Some(iv) = self.var_interval(v, env) else {
                    return false;
                };
                if !iv.lo.checked_add(term.const_off).is_some_and(|l| l >= 0) {
                    return false;
                }
                if min_len_opt.is_some_and(|ml| iv.hi.checked_add(need).is_some_and(|h| h <= ml)) {
                    return true;
                }
                // `v - target <= -need`  <=>  `v + const_off + width <= target`
                if let Some(d) = self.query_diff_le(&Atom::Var(v.clone()), target) {
                    if d.checked_add(need).is_some_and(|s| s <= 0) {
                        return true;
                    }
                }
                // Check `SumBound`: if `v + other + sb.offset <= sb.target <= target + td`
                // and `other >= lo_other`, then `v + (lo_other + sb.offset) <= target + td`,
                // so `v + need <= target` holds when `need + td <= lo_other + sb.offset`!
                for sb in &self.sum_bounds {
                    let other = if sb.a == *v {
                        Some(&sb.b)
                    } else if sb.b == *v {
                        Some(&sb.a)
                    } else {
                        None
                    };
                    let Some(other_v) = other else {
                        continue;
                    };
                    let Some(other_iv) = self.var_interval(other_v, env) else {
                        continue;
                    };
                    if other_iv.lo < 0 {
                        continue;
                    }
                    let target_delta = match &sb.target {
                        SumTarget::Atom(ta) => self.query_diff_le(ta, target),
                        SumTarget::Const(tc) => min_len_opt.and_then(|ml| {
                            if (*tc as i128) <= ml {
                                Some((*tc as i128) - ml)
                            } else {
                                None
                            }
                        }),
                    };
                    let Some(td) = target_delta else {
                        continue;
                    };
                    if let (Some(avail), Some(req)) = (
                        other_iv.lo.checked_add(sb.offset),
                        need.checked_add(td),
                    ) {
                        if req <= avail {
                            return true;
                        }
                    }
                }
                false
            }
            [a, b] => {
                let (Some(ai), Some(bi)) = (self.var_interval(a, env), self.var_interval(b, env))
                else {
                    return false;
                };
                if !ai
                    .lo
                    .checked_add(bi.lo)
                    .and_then(|s| s.checked_add(term.const_off))
                    .is_some_and(|l| l >= 0)
                {
                    return false;
                }
                if let Some(ml) = min_len_opt {
                    if self.prove_affine_le_const(term, width, ml, env) {
                        return true;
                    }
                }
                // Check substituting finite `hi(b)` into `a - target <= -(hi(b) + need)`
                if bi.hi <= Self::max_slice_len(env.ptr_bits()) {
                    if let Some(d) = self.query_diff_le(&Atom::Var(a.clone()), target) {
                        if d.checked_add(bi.hi)
                            .and_then(|s| s.checked_add(need))
                            .is_some_and(|s| s <= 0)
                        {
                            return true;
                        }
                    }
                }
                // Symmetrically substitute finite `hi(a)` into `b - target <= -(hi(a) + need)`
                if ai.hi <= Self::max_slice_len(env.ptr_bits()) {
                    if let Some(d) = self.query_diff_le(&Atom::Var(b.clone()), target) {
                        if d.checked_add(ai.hi)
                            .and_then(|s| s.checked_add(need))
                            .is_some_and(|s| s <= 0)
                        {
                            return true;
                        }
                    }
                }
                // Check against 2-variable `SumBound`: `sb.a + sb.b + sb.offset <= sb.target`
                for sb in &self.sum_bounds {
                    let target_delta = match &sb.target {
                        SumTarget::Atom(ta) => self.query_diff_le(ta, target),
                        SumTarget::Const(tc) => {
                            min_len_opt.and_then(|ml| {
                                if (*tc as i128) <= ml {
                                    Some((*tc as i128) - ml)
                                } else {
                                    None
                                }
                            })
                        }
                    };
                    let Some(td) = target_delta else {
                        continue;
                    };
                    // We need `a + b + need <= target`, and we know `sb.a + sb.b + sb.offset <= sb.target <= target + td`.
                    // Equivalently: `(a - sb.a) + (b - sb.b) + need - sb.offset + td <= 0`.
                    let Some(adj_need) = need.checked_add(td) else {
                        continue;
                    };
                    if self.sum_bound_implies_pair(sb, a, b, adj_need) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    /// Returns `true` if `sb` (`sb.a + sb.b + sb.offset <= target`) plus diff constraints
    /// proves `x + y + need <= target`.
    fn sum_bound_implies_pair(&self, sb: &SumBound, x: &str, y: &str, need: i128) -> bool {
        let try_order = |p: &str, q: &str| -> bool {
            let Some(dp) = self.query_diff_le(&Atom::Var(p.to_string()), &Atom::Var(sb.a.clone()))
            else {
                return false;
            };
            let Some(dq) = self.query_diff_le(&Atom::Var(q.to_string()), &Atom::Var(sb.b.clone()))
            else {
                return false;
            };
            dp.checked_add(dq)
                .and_then(|s| s.checked_add(need))
                .and_then(|s| s.checked_sub(sb.offset))
                .is_some_and(|s| s <= 0)
        };
        try_order(x, y) || try_order(y, x)
    }

    /// Decomposes an index expression into `v0 + v1 + const_off` (up to 2 non-negative vars)
    /// while proving EVERY intermediate `+` and `-` in the expression cannot overflow/underflow
    /// and the final value is guaranteed `>= 0`.
    fn extract_checked_affine(&self, expr: &Expr, env: &dyn BceEnv) -> Option<AffineTerm> {
        let term = self.extract_checked_affine_inner(expr, env)?;
        // Verify non-negativity of the overall affine term.
        let mut min_sum: i128 = term.const_off;
        for v in &term.vars {
            let iv = self.var_interval(v, env)?;
            if iv.lo < 0 {
                return None;
            }
            min_sum = min_sum.checked_add(iv.lo)?;
        }
        if min_sum < 0 {
            return None;
        }
        Some(term)
    }

    fn extract_checked_affine_inner(&self, expr: &Expr, env: &dyn BceEnv) -> Option<AffineTerm> {
        // Constant expression
        if let Some(c) = Self::extract_const_i128(expr, env) {
            if c >= 0 {
                return Some(AffineTerm {
                    vars: Vec::new(),
                    const_off: c,
                });
            }
            return None;
        }
        // Single scalar variable
        if let Some(v) = Self::extract_ident(expr) {
            let iv = self.var_interval(v, env)?;
            if iv.lo >= 0 {
                return Some(AffineTerm {
                    vars: vec![v.to_string()],
                    const_off: 0,
                });
            }
            return None;
        }
        // Lossless cast `(inner as usize)`
        if let ExprKind::Cast { expr: inner, .. } = &expr.kind {
            let dst_ty = env.expr_int_type(expr)?;
            let src_iv = self.eval_interval(inner, env)?;
            if src_iv.lo >= 0 && src_iv.lo >= dst_ty.min_val() && src_iv.hi <= dst_ty.max_val() {
                if let Some(t) = self.extract_checked_affine_inner(inner, env) {
                    return Some(t);
                }
            }
            return None;
        }
        // Binary `+` / `-`
        if let ExprKind::Binary { op, lhs, rhs } = &expr.kind {
            let ty = self.expr_type_or_usize(expr, env);
            if !self.same_math(*op, lhs, rhs, env) {
                return None;
            }
            match op {
                BinOp::Add => {
                    let lt = self.extract_checked_affine_inner(lhs, env)?;
                    let rt = self.extract_checked_affine_inner(rhs, env)?;
                    if lt.vars.len() + rt.vars.len() > 2 {
                        return None;
                    }
                    // Prove `lhs + rhs` cannot overflow `ty`!
                    if !self.prove_add_no_overflow(lhs, &lt, rhs, &rt, ty, env) {
                        return None;
                    }
                    let mut vars = lt.vars;
                    vars.extend(rt.vars);
                    let const_off = lt.const_off.checked_add(rt.const_off)?;
                    return Some(AffineTerm { vars, const_off });
                }
                BinOp::Sub => {
                    let lt = self.extract_checked_affine_inner(lhs, env)?;
                    let k = Self::extract_const_i128(rhs, env)?;
                    if k < 0 {
                        return None;
                    }
                    // Prove `lhs >= k` so `lhs - k` cannot underflow!
                    let mut lhs_min = lt.const_off;
                    for v in &lt.vars {
                        let iv = self.var_interval(v, env)?;
                        if iv.lo < 0 {
                            return None;
                        }
                        lhs_min = lhs_min.checked_add(iv.lo)?;
                    }
                    if lhs_min < k {
                        return None;
                    }
                    return Some(AffineTerm {
                        vars: lt.vars,
                        const_off: lt.const_off.checked_sub(k)?,
                    });
                }
                _ => {}
            }
        }
        None
    }

    /// Proves that `lhs + rhs` does not overflow `ty.max_val()`.
    fn prove_add_no_overflow(
        &self,
        lhs: &Expr,
        lt: &AffineTerm,
        rhs: &Expr,
        rt: &AffineTerm,
        ty: IntTypeInfo,
        env: &dyn BceEnv,
    ) -> bool {
        // 1. Direct interval check
        if let (Some(li), Some(ri)) = (self.eval_interval(lhs, env), self.eval_interval(rhs, env)) {
            if li.lo >= 0
                && ri.lo >= 0
                && li.hi.checked_add(ri.hi).is_some_and(|s| s <= ty.max_val())
            {
                return true;
            }
        }
        if ty.signed || ty.bits < env.ptr_bits() {
            return false;
        }
        let half_max = Self::max_slice_len(env.ptr_bits());
        let term_le_half = |t: &AffineTerm| -> bool {
            match t.vars.as_slice() {
                [] => t.const_off >= 0 && t.const_off <= half_max,
                [v] => {
                    if self.is_var_slice_bounded(v, env) && t.const_off <= 0 {
                        return true;
                    }
                    if let Some(iv) = self.var_interval(v, env) {
                        if iv.lo >= 0
                            && iv.hi.checked_add(t.const_off).is_some_and(|h| h <= half_max)
                        {
                            return true;
                        }
                    }
                    // Also `v + k <= half_max` if `v - SliceLen <= -k` (or bounded var)
                    if t.const_off > 0 && self.is_var_slice_bounded(v, env) {
                        if let Some(edges) = self.diff_le.get(&Atom::Var(v.clone())) {
                            if edges.iter().any(|(dst, &c)| {
                                (matches!(dst, Atom::SliceLen(_))
                                    || matches!(dst, Atom::Var(u) if self.is_var_slice_bounded(u, env)))
                                    && c + t.const_off <= 0
                            }) {
                                return true;
                            }
                        }
                    }
                    false
                }
                [a, b] => {
                    // Check if `a + b + const_off <= some slice-bounded target` via `sum_bounds`!
                    for sb in &self.sum_bounds {
                        let target_ok = match &sb.target {
                            SumTarget::Atom(Atom::SliceLen(_)) => true,
                            SumTarget::Atom(Atom::Var(u)) => self.is_var_slice_bounded(u, env),
                            SumTarget::Const(c) => (*c as i128) <= half_max,
                        };
                        if target_ok && self.sum_bound_implies_pair(sb, a, b, t.const_off) {
                            return true;
                        }
                    }
                    false
                }
                _ => false,
            }
        };
        // `half_max + half_max = 2 * isize::MAX = u64::MAX - 1 < u64::MAX`!
        if term_le_half(lt) && term_le_half(rt) {
            return true;
        }
        false
    }

    fn extract_root_ident_opt(expr: &Expr, peel_index: bool) -> Option<String> {
        let mut cur = expr;
        loop {
            match &cur.kind {
                ExprKind::Path(p) if p.segments.len() == 1 => return Some(p.segments[0].clone()),
                ExprKind::FieldAccess { target, .. } => cur = target,
                ExprKind::Index { target, .. } if peel_index => cur = target,
                ExprKind::Unary { expr: inner, .. } => cur = inner,
                _ => return None,
            }
        }
    }

    pub(crate) fn collect_pattern_idents(pat: &Pattern, out: &mut HashSet<String>) {
        match &pat.kind {
            PatternKind::Path(p) if p.segments.len() == 1 => {
                out.insert(p.segments[0].clone());
            }
            PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
                for p in ps {
                    Self::collect_pattern_idents(p, out);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn collect_block_mutated_vars(block: &Block, out: &mut HashSet<String>) {
        let mut shadowed = HashSet::new();
        Self::collect_block_mutated_vars_inner(block, Look::THROUGH_INDEX, &mut shadowed, out);
    }

    pub(crate) fn collect_block_mutated_vars_no_index(block: &Block, out: &mut HashSet<String>) {
        let mut shadowed = HashSet::new();
        Self::collect_block_mutated_vars_inner(block, Look::NAMES, &mut shadowed, out);
    }

    pub(crate) fn collect_expr_mutated_vars_no_index(expr: &Expr, out: &mut HashSet<String>) {
        let mut shadowed = HashSet::new();
        Self::collect_expr_mutated_vars_inner(expr, Look::NAMES, &mut shadowed, out);
    }

    /// The variables that `expr` changes on the way to its value. `i.wrapping_add(1)` is not one.
    pub(crate) fn collect_changed_by_expr(expr: &Expr, out: &mut HashSet<String>) {
        let look = Look { number_methods_read: true, ..Look::NAMES };
        Self::collect_expr_mutated_vars_inner(expr, look, &mut HashSet::new(), out);
    }

    fn collect_expr_mutated_vars(expr: &Expr, out: &mut HashSet<String>) {
        let mut shadowed = HashSet::new();
        Self::collect_expr_mutated_vars_inner(expr, Look::THROUGH_INDEX, &mut shadowed, out);
    }

    fn collect_block_mutated_vars_inner(
        block: &Block,
        look: Look,
        shadowed: &mut HashSet<String>,
        out: &mut HashSet<String>,
    ) {
        let saved = shadowed.clone();
        for s in &block.stmts {
            Self::collect_stmt_mutated_vars_inner(s, look, shadowed, out);
        }
        if let Some(t) = &block.tail {
            Self::collect_tail_mutated_vars_inner(t, look, shadowed, out);
        }
        *shadowed = saved;
    }

    fn collect_stmt_mutated_vars_inner(
        stmt: &Stmt,
        look: Look,
        shadowed: &mut HashSet<String>,
        out: &mut HashSet<String>,
    ) {
        match stmt {
            Stmt::Tail(t) => Self::collect_tail_mutated_vars_inner(t, look, shadowed, out),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                Self::collect_block_mutated_vars_inner(body, look, shadowed, out);
            }
            Stmt::For {
                var, iter, body, ..
            }
            | Stmt::ParFor {
                var, iter, body, ..
            } => {
                Self::collect_expr_mutated_vars_inner(iter, look, shadowed, out);
                let inserted = shadowed.insert(var.clone());
                Self::collect_block_mutated_vars_inner(body, look, shadowed, out);
                if inserted {
                    shadowed.remove(var);
                }
            }
            Stmt::While { cond, body, .. } => {
                Self::collect_expr_mutated_vars_inner(cond, look, shadowed, out);
                Self::collect_block_mutated_vars_inner(body, look, shadowed, out);
            }
        }
    }

    fn collect_tail_mutated_vars_inner(
        ts: &TailStmt,
        look: Look,
        shadowed: &mut HashSet<String>,
        out: &mut HashSet<String>,
    ) {
        match ts {
            TailStmt::Let { pattern, init, .. } => {
                Self::collect_expr_mutated_vars_inner(init, look, shadowed, out);
                Self::collect_pattern_idents(pattern, shadowed);
            }
            TailStmt::Assign { lhs, rhs, .. } => {
                if let Some(root) = Self::extract_root_ident_opt(lhs, look.peel_index) {
                    if !shadowed.contains(&root) {
                        out.insert(root);
                    }
                }
                Self::collect_expr_mutated_vars_inner(lhs, look, shadowed, out);
                Self::collect_expr_mutated_vars_inner(rhs, look, shadowed, out);
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                if let Some(v) = value {
                    Self::collect_expr_mutated_vars_inner(v, look, shadowed, out);
                }
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
                Self::collect_expr_mutated_vars_inner(cond, look, shadowed, out);
            }
            TailStmt::Expr(e) => Self::collect_expr_mutated_vars_inner(e, look, shadowed, out),
            TailStmt::Continue { .. } => {}
        }
    }

    fn collect_expr_mutated_vars_inner(
        expr: &Expr,
        look: Look,
        shadowed: &mut HashSet<String>,
        out: &mut HashSet<String>,
    ) {
        match &expr.kind {
            ExprKind::Unary {
                op: UnaryOp::RefMut,
                expr: inner,
            } => {
                if let Some(root) = Self::extract_root_ident_opt(inner, look.peel_index) {
                    if !shadowed.contains(&root) {
                        out.insert(root);
                    }
                }
                Self::collect_expr_mutated_vars_inner(inner, look, shadowed, out);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::FieldAccess { target: inner, .. } => {
                Self::collect_expr_mutated_vars_inner(inner, look, shadowed, out);
            }
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                Self::collect_expr_mutated_vars_inner(lhs, look, shadowed, out);
                Self::collect_expr_mutated_vars_inner(rhs, look, shadowed, out);
            }
            ExprKind::Call { callee, args, .. } => {
                if let ExprKind::FieldAccess { target, field } = &callee.kind {
                    if !matches!(
                        field.as_str(),
                        "len"
                            | "is_empty"
                            | "rows"
                            | "cols"
                            | "as_flat"
                            | "as_bytes"
                            | "bytes_packed"
                            | "bytes_200bpw"
                            | "rotate_left"
                            | "rotate_right"
                            | "sqrt"
                            | "sin"
                            | "cos"
                            | "tan"
                            | "atan"
                            | "abs"
                            | "fabs"
                            | "exp"
                            | "log"
                            | "ln"
                            | "tanh"
                            | "floor"
                            | "ceil"
                            | "round"
                            | "min"
                            | "max"
                            | "clone"
                            | "norm2"
                            | "max_bond_dim"
                            | "peak_bytes"
                            | "n_qubits"
                            | "truncation_error"
                            | "bond_entropy"
                            | "exp_zz"
                            | "expectation_local"
                    ) && !(look.number_methods_read && super::FnEmitter::method_only_reads(field))
                    {
                        if let Some(root) = Self::extract_root_ident_opt(target, look.peel_index) {
                            if !shadowed.contains(&root) {
                                out.insert(root);
                            }
                        }
                    }
                }
                Self::collect_expr_mutated_vars_inner(callee, look, shadowed, out);
                for a in args {
                    Self::collect_expr_mutated_vars_inner(&a.value, look, shadowed, out);
                }
            }
            ExprKind::Index { target, indices } => {
                Self::collect_expr_mutated_vars_inner(target, look, shadowed, out);
                for idx in indices {
                    Self::collect_expr_mutated_vars_inner(idx, look, shadowed, out);
                }
            }
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                Self::collect_block_mutated_vars_inner(b, look, shadowed, out);
            }
            ExprKind::If { .. } => {
                let mut cur = expr;
                loop {
                    let ExprKind::If {
                        cond,
                        then_block,
                        else_branch,
                    } = &cur.kind
                    else {
                        Self::collect_expr_mutated_vars_inner(cur, look, shadowed, out);
                        break;
                    };
                    Self::collect_expr_mutated_vars_inner(cond, look, shadowed, out);
                    Self::collect_block_mutated_vars_inner(then_block, look, shadowed, out);
                    match else_branch {
                        Some(ElseBranch::Block(b)) => {
                            Self::collect_block_mutated_vars_inner(b, look, shadowed, out);
                            break;
                        }
                        Some(ElseBranch::If(e)) => cur = e,
                        None => break,
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                Self::collect_expr_mutated_vars_inner(scrutinee, look, shadowed, out);
                for arm in arms {
                    let saved = shadowed.clone();
                    Self::collect_pattern_idents(&arm.pattern, shadowed);
                    Self::collect_expr_mutated_vars_inner(&arm.body, look, shadowed, out);
                    *shadowed = saved;
                }
            }
            ExprKind::ParReduce {
                init,
                var,
                iter,
                body,
                ..
            } => {
                Self::collect_expr_mutated_vars_inner(init, look, shadowed, out);
                Self::collect_expr_mutated_vars_inner(iter, look, shadowed, out);
                let inserted = shadowed.insert(var.clone());
                Self::collect_block_mutated_vars_inner(body, look, shadowed, out);
                if inserted {
                    shadowed.remove(var);
                }
            }
            ExprKind::Closure { params, body, .. } => {
                let saved = shadowed.clone();
                for p in params {
                    shadowed.insert(p.name.clone());
                }
                Self::collect_expr_mutated_vars_inner(body, look, shadowed, out);
                *shadowed = saved;
            }
            ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
                for e in elems {
                    Self::collect_expr_mutated_vars_inner(e, look, shadowed, out);
                }
            }
            ExprKind::Alloc { size, .. } => {
                Self::collect_expr_mutated_vars_inner(size, look, shadowed, out);
            }
            ExprKind::TensorNew { dims, args, .. } => {
                for d in dims {
                    Self::collect_expr_mutated_vars_inner(d, look, shadowed, out);
                }
                for a in args {
                    Self::collect_expr_mutated_vars_inner(&a.value, look, shadowed, out);
                }
            }
            ExprKind::MpsNew {
                length, chi, args, ..
            } => {
                Self::collect_expr_mutated_vars_inner(length, look, shadowed, out);
                Self::collect_expr_mutated_vars_inner(chi, look, shadowed, out);
                for a in args {
                    Self::collect_expr_mutated_vars_inner(&a.value, look, shadowed, out);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Path(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => {}
        }
    }
}

/// The number a `const NAME: ty = expr` has in the running program, or `None` when working it out
/// here could give another one: a step or a cast that leaves its type.
pub(crate) fn const_value(
    expr: &Expr,
    ty: IntTypeInfo,
    known: &HashMap<String, (i128, IntTypeInfo)>,
) -> Option<i128> {
    let v = match &expr.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => i128::try_from(*value).ok()?,
        ExprKind::Path(p) if p.segments.len() == 1 => known.get(&p.segments[0])?.0,
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => const_value(inner, IntTypeInfo { signed: true, ..ty }, known).or_else(|| {
            // The magnitude of the smallest number doesn't fit on its own.
            const_value(inner, IntTypeInfo { signed: false, ..ty }, known)
        })?
        .checked_neg()?,
        // What type a sum inside a cast has isn't known here, a plain number's doesn't matter.
        ExprKind::Cast { expr: inner, .. }
            if matches!(inner.kind, ExprKind::Path(_)) || WuffsBceState::is_literal(inner) =>
        {
            const_value(inner, ty, known)?
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let (l, r) = (const_value(lhs, ty, known)?, const_value(rhs, ty, known)?);
            match op {
                BinOp::Add => l.checked_add(r)?,
                BinOp::Sub => l.checked_sub(r)?,
                BinOp::Mul => l.checked_mul(r)?,
                BinOp::Div => l.checked_div(r)?,
                BinOp::Rem => l.checked_rem(r)?,
                BinOp::BitAnd => l & r,
                BinOp::BitOr => l | r,
                BinOp::Shl if (0..i128::from(ty.bits)).contains(&r) && l >= 0 => {
                    l.checked_mul(1i128 << r)?
                }
                BinOp::Shr if (0..i128::from(ty.bits)).contains(&r) => l >> r,
                _ => return None,
            }
        }
        _ => return None,
    };
    Interval::exact(v).fits(ty).then_some(v)
}

/// Calls `f` on `expr` and on every expression inside it, closures and nested blocks included.
pub(crate) fn visit_exprs(expr: &Expr, f: &mut dyn FnMut(&Expr)) {
    f(expr);
    match &expr.kind {
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Cast { expr: inner, .. }
        | ExprKind::FieldAccess { target: inner, .. }
        | ExprKind::Alloc { size: inner, .. }
        | ExprKind::Closure { body: inner, .. } => visit_exprs(inner, f),
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            visit_exprs(lhs, f);
            visit_exprs(rhs, f);
        }
        ExprKind::Call { callee, args, .. } => {
            visit_exprs(callee, f);
            args.iter().for_each(|a| visit_exprs(&a.value, f));
        }
        ExprKind::Index { target, indices } => {
            visit_exprs(target, f);
            indices.iter().for_each(|i| visit_exprs(i, f));
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => visit_block_exprs(b, f),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            visit_exprs(cond, f);
            visit_block_exprs(then_block, f);
            match else_branch {
                Some(ElseBranch::Block(b)) => visit_block_exprs(b, f),
                Some(ElseBranch::If(e)) => visit_exprs(e, f),
                None => {}
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            visit_exprs(scrutinee, f);
            arms.iter().for_each(|a| visit_exprs(&a.body, f));
        }
        ExprKind::ParReduce {
            init, iter, body, ..
        } => {
            visit_exprs(init, f);
            visit_exprs(iter, f);
            visit_block_exprs(body, f);
        }
        ExprKind::Array(es) | ExprKind::Tuple(es) => es.iter().for_each(|e| visit_exprs(e, f)),
        ExprKind::TensorNew { dims, args, .. } => {
            dims.iter().for_each(|d| visit_exprs(d, f));
            args.iter().for_each(|a| visit_exprs(&a.value, f));
        }
        ExprKind::MpsNew {
            length, chi, args, ..
        } => {
            visit_exprs(length, f);
            visit_exprs(chi, f);
            args.iter().for_each(|a| visit_exprs(&a.value, f));
        }
        ExprKind::Literal(_)
        | ExprKind::Path(_)
        | ExprKind::Unit
        | ExprKind::QRegNew { .. }
        | ExprKind::TensorContract { .. } => {}
    }
}

pub(crate) fn visit_block_exprs(block: &Block, f: &mut dyn FnMut(&Expr)) {
    fn tail(t: &TailStmt, f: &mut dyn FnMut(&Expr)) {
        match t {
            TailStmt::Let { init, .. } => visit_exprs(init, f),
            TailStmt::Assign { lhs, rhs, .. } => {
                visit_exprs(lhs, f);
                visit_exprs(rhs, f);
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                if let Some(v) = value {
                    visit_exprs(v, f);
                }
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => visit_exprs(cond, f),
            TailStmt::Expr(e) => visit_exprs(e, f),
            TailStmt::Continue { .. } => {}
        }
    }
    for s in &block.stmts {
        match s {
            Stmt::Tail(t) => tail(t, f),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => visit_block_exprs(body, f),
            Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
                visit_exprs(iter, f);
                visit_block_exprs(body, f);
            }
            Stmt::While { cond, body, .. } => {
                visit_exprs(cond, f);
                visit_block_exprs(body, f);
            }
        }
    }
    if let Some(t) = &block.tail {
        tail(t, f);
    }
}

pub(crate) fn expr_mentions(expr: &Expr, name: &str) -> bool {
    let mut found = false;
    visit_exprs(expr, &mut |e| found |= WuffsBceState::extract_ident(e) == Some(name));
    found
}

/// Names whose `&mut` outlives the expression it is in, so a later write can reach them without
/// naming them: `let p = &mut x`, a struct that holds `&mut x`, `let p = same(&mut x)`.
///
/// `f(&mut x)` is over when `f` returns, unless `f` can keep the reference. `keeps(call)` says
/// whether it can. The call itself already ends the facts about `x`.
pub(crate) fn names_written_through_borrows(
    block: &Block,
    keeps: &mut dyn FnMut(&Expr) -> bool,
) -> HashSet<String> {
    let mut over_after_call = HashSet::new();
    let mut out = HashSet::new();
    visit_block_exprs(block, &mut |e| match &e.kind {
        // A call comes before its arguments here.
        ExprKind::Call { callee, args, .. } => {
            let is_borrow =
                |a: &Expr| matches!(a.kind, ExprKind::Unary { op: UnaryOp::RefMut, .. });
            let method_of = match &callee.kind {
                ExprKind::FieldAccess { target, .. } => WuffsBceState::extract_ident(target),
                _ => None,
            };
            if method_of.is_none() && !args.iter().any(|a| is_borrow(&a.value)) {
                return;
            }
            if keeps(e) {
                out.extend(method_of.map(str::to_string));
            } else {
                over_after_call.extend(args.iter().filter(|a| is_borrow(&a.value)).map(|a| a.value.id));
            }
        }
        ExprKind::Unary {
            op: UnaryOp::RefMut,
            expr: inner,
        } if !over_after_call.contains(&e.id) => {
            out.extend(WuffsBceState::extract_root_ident_opt(inner, false));
        }
        _ => {}
    });
    out
}

#[derive(Debug, Clone, Copy)]
enum MonotonicStep {
    Up { max_step: i128 },
    Down { max_step: i128 },
}

#[derive(Default)]
struct MonotonicScan {
    up_total: i128,
    down_total: i128,
    invalid: bool,
}

impl MonotonicScan {
    fn scan_block(&mut self, var: &str, block: &Block, env: &dyn BceEnv, forbid_assign: bool) {
        if self.invalid {
            return;
        }
        for s in &block.stmts {
            self.scan_stmt(var, s, env, forbid_assign);
            if self.invalid {
                return;
            }
        }
        if let Some(t) = &block.tail {
            self.scan_tail(var, t, env, forbid_assign);
        }
    }

    fn scan_stmt(&mut self, var: &str, stmt: &Stmt, env: &dyn BceEnv, forbid_assign: bool) {
        match stmt {
            Stmt::Tail(t) => self.scan_tail(var, t, env, forbid_assign),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                self.scan_block(var, body, env, forbid_assign);
            }
            Stmt::For {
                var: fvar,
                iter,
                body,
                ..
            }
            | Stmt::ParFor {
                var: fvar,
                iter,
                body,
                ..
            } => {
                if fvar == var {
                    self.invalid = true;
                    return;
                }
                self.scan_expr(var, iter, env, forbid_assign);
                // Nested loop could execute unknown number of times -> forbid mutating `var` inside it!
                self.scan_block(var, body, env, true);
            }
            Stmt::While { cond, body, .. } => {
                self.scan_expr(var, cond, env, true);
                self.scan_block(var, body, env, true);
            }
        }
    }

    fn scan_tail(&mut self, var: &str, ts: &TailStmt, env: &dyn BceEnv, forbid_assign: bool) {
        match ts {
            TailStmt::Let { pattern, init, .. } => {
                if Self::pattern_binds(pattern, var) {
                    self.invalid = true;
                    return;
                }
                self.scan_expr(var, init, env, forbid_assign);
            }
            TailStmt::Assign { lhs, op, rhs, .. } => {
                self.scan_expr(var, rhs, env, forbid_assign);
                if WuffsBceState::extract_ident(lhs) == Some(var) {
                    if forbid_assign {
                        self.invalid = true;
                        return;
                    }
                    match op {
                        AssignOp::AddAssign => {
                            if let Some(k) = WuffsBceState::extract_const_i128(rhs, env) {
                                if k >= 0 {
                                    if let Some(next) = self.up_total.checked_add(k) {
                                        self.up_total = next;
                                        return;
                                    }
                                }
                            }
                            self.invalid = true;
                        }
                        AssignOp::SubAssign => {
                            if let Some(k) = WuffsBceState::extract_const_i128(rhs, env) {
                                if k >= 0 {
                                    if let Some(next) = self.down_total.checked_add(k) {
                                        self.down_total = next;
                                        return;
                                    }
                                }
                            }
                            self.invalid = true;
                        }
                        AssignOp::Assign => {
                            if let ExprKind::Binary {
                                op: bop @ (BinOp::Add | BinOp::Sub),
                                lhs: bl,
                                rhs: br,
                            } = &rhs.kind
                            {
                                let k_opt = if WuffsBceState::extract_ident(bl) == Some(var) {
                                    WuffsBceState::extract_const_i128(br, env)
                                } else if *bop == BinOp::Add
                                    && WuffsBceState::extract_ident(br) == Some(var)
                                {
                                    WuffsBceState::extract_const_i128(bl, env)
                                } else {
                                    None
                                };
                                if let Some(k) = k_opt {
                                    if k >= 0 {
                                        if *bop == BinOp::Add {
                                            if let Some(next) = self.up_total.checked_add(k) {
                                                self.up_total = next;
                                                return;
                                            }
                                        } else if let Some(next) = self.down_total.checked_add(k) {
                                            self.down_total = next;
                                            return;
                                        }
                                    }
                                }
                            }
                            self.invalid = true;
                        }
                        _ => {
                            self.invalid = true;
                        }
                    }
                } else {
                    self.scan_expr(var, lhs, env, forbid_assign);
                }
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                if let Some(v) = value {
                    self.scan_expr(var, v, env, forbid_assign);
                }
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
                self.scan_expr(var, cond, env, forbid_assign);
            }
            TailStmt::Expr(e) => self.scan_expr(var, e, env, forbid_assign),
            TailStmt::Continue { .. } => {}
        }
    }

    fn scan_expr(&mut self, var: &str, expr: &Expr, env: &dyn BceEnv, forbid_assign: bool) {
        if self.invalid {
            return;
        }
        match &expr.kind {
            ExprKind::Unary {
                op: UnaryOp::RefMut,
                expr: inner,
            } => {
                if WuffsBceState::extract_ident(inner) == Some(var) {
                    self.invalid = true;
                    return;
                }
                self.scan_expr(var, inner, env, forbid_assign);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::FieldAccess { target: inner, .. } => {
                self.scan_expr(var, inner, env, forbid_assign);
            }
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                self.scan_expr(var, lhs, env, forbid_assign);
                self.scan_expr(var, rhs, env, forbid_assign);
            }
            ExprKind::Call { callee, args, .. } => {
                self.scan_expr(var, callee, env, forbid_assign);
                for a in args {
                    self.scan_expr(var, &a.value, env, forbid_assign);
                }
            }
            ExprKind::Index { target, indices } => {
                self.scan_expr(var, target, env, forbid_assign);
                for idx in indices {
                    self.scan_expr(var, idx, env, forbid_assign);
                }
            }
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                self.scan_block(var, b, env, forbid_assign);
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                self.scan_expr(var, cond, env, forbid_assign);
                let mut then_scan = MonotonicScan::default();
                then_scan.scan_block(var, then_block, env, forbid_assign);
                let mut else_scan = MonotonicScan::default();
                match else_branch {
                    Some(ElseBranch::Block(eb)) => {
                        else_scan.scan_block(var, eb, env, forbid_assign);
                    }
                    Some(ElseBranch::If(eif)) => {
                        else_scan.scan_expr(var, eif, env, forbid_assign);
                    }
                    None => {}
                }
                if then_scan.invalid || else_scan.invalid {
                    self.invalid = true;
                    return;
                }
                // Mutually exclusive branches: take max step of either branch!
                let up_b = then_scan.up_total.max(else_scan.up_total);
                let dn_b = then_scan.down_total.max(else_scan.down_total);
                match (self.up_total.checked_add(up_b), self.down_total.checked_add(dn_b)) {
                    (Some(u), Some(d)) => {
                        self.up_total = u;
                        self.down_total = d;
                    }
                    _ => {
                        self.invalid = true;
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                self.scan_expr(var, scrutinee, env, forbid_assign);
                let mut arm_up = 0i128;
                let mut arm_dn = 0i128;
                for arm in arms {
                    if Self::pattern_binds(&arm.pattern, var) {
                        self.invalid = true;
                        return;
                    }
                    let mut arm_scan = MonotonicScan::default();
                    arm_scan.scan_expr(var, &arm.body, env, forbid_assign);
                    if arm_scan.invalid {
                        self.invalid = true;
                        return;
                    }
                    arm_up = arm_up.max(arm_scan.up_total);
                    arm_dn = arm_dn.max(arm_scan.down_total);
                }
                match (self.up_total.checked_add(arm_up), self.down_total.checked_add(arm_dn)) {
                    (Some(u), Some(d)) => {
                        self.up_total = u;
                        self.down_total = d;
                    }
                    _ => {
                        self.invalid = true;
                    }
                }
            }
            ExprKind::Array(es) | ExprKind::Tuple(es) => {
                for e in es {
                    self.scan_expr(var, e, env, forbid_assign);
                }
            }
            ExprKind::Alloc { size, .. } => self.scan_expr(var, size, env, forbid_assign),
            ExprKind::ParReduce {
                init,
                var: rv,
                iter,
                body,
                ..
            } => {
                if rv == var {
                    self.invalid = true;
                    return;
                }
                self.scan_expr(var, init, env, forbid_assign);
                self.scan_expr(var, iter, env, forbid_assign);
                self.scan_block(var, body, env, true);
            }
            ExprKind::Closure { params, body, .. } => {
                if params.iter().any(|p| p.name == var) {
                    self.invalid = true;
                    return;
                }
                self.scan_expr(var, body, env, true);
            }
            ExprKind::TensorNew { dims, args, .. } => {
                for d in dims {
                    self.scan_expr(var, d, env, forbid_assign);
                }
                for a in args {
                    self.scan_expr(var, &a.value, env, forbid_assign);
                }
            }
            ExprKind::MpsNew {
                length, chi, args, ..
            } => {
                self.scan_expr(var, length, env, forbid_assign);
                self.scan_expr(var, chi, env, forbid_assign);
                for a in args {
                    self.scan_expr(var, &a.value, env, forbid_assign);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Path(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => {}
        }
    }

    fn pattern_binds(pat: &Pattern, var: &str) -> bool {
        match &pat.kind {
            PatternKind::Path(p) if p.segments.len() == 1 => p.segments[0] == var,
            PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
                ps.iter().any(|p| Self::pattern_binds(p, var))
            }
            _ => false,
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use phase_lexer::Span;
    use phase_parser::parse_program;

    struct MockEnv {
        vars: HashMap<String, IntTypeInfo>,
        consts: HashMap<String, i128>,
        slices: HashSet<String>,
        ptr_bits: u16,
    }

    impl MockEnv {
        fn new() -> Self {
            Self {
                vars: HashMap::new(),
                consts: HashMap::new(),
                slices: HashSet::new(),
                ptr_bits: 64,
            }
        }

        fn slice_var(mut self, name: &str) -> Self {
            self.slices.insert(name.to_string());
            self
        }

        fn u64_var(mut self, name: &str) -> Self {
            self.vars.insert(
                name.to_string(),
                IntTypeInfo {
                    signed: false,
                    bits: 64,
                },
            );
            self
        }

        fn u32_var(mut self, name: &str) -> Self {
            self.vars.insert(
                name.to_string(),
                IntTypeInfo {
                    signed: false,
                    bits: 32,
                },
            );
            self
        }

        fn u8_var(mut self, name: &str) -> Self {
            self.vars.insert(
                name.to_string(),
                IntTypeInfo {
                    signed: false,
                    bits: 8,
                },
            );
            self
        }

        fn i32_var(mut self, name: &str) -> Self {
            self.vars.insert(
                name.to_string(),
                IntTypeInfo {
                    signed: true,
                    bits: 32,
                },
            );
            self
        }

        fn const_i(mut self, name: &str, v: i128) -> Self {
            self.consts.insert(name.to_string(), v);
            self
        }
    }

    impl BceEnv for MockEnv {
        fn var_int_type(&self, name: &str) -> Option<IntTypeInfo> {
            self.vars.get(name).copied()
        }

        fn const_int_val(&self, name: &str) -> Option<i128> {
            self.consts.get(name).copied()
        }

        fn expr_int_type(&self, expr: &Expr) -> Option<IntTypeInfo> {
            match &expr.kind {
                ExprKind::Path(p) if p.segments.len() == 1 => {
                    if let Some(t) = self.vars.get(&p.segments[0]) {
                        return Some(*t);
                    }
                    if self.consts.contains_key(&p.segments[0]) {
                        return Some(IntTypeInfo {
                            signed: false,
                            bits: 64,
                        });
                    }
                    None
                }
                ExprKind::Literal(Literal::Int { suffix, .. }) => match suffix.as_deref() {
                    Some("u8") => Some(IntTypeInfo { signed: false, bits: 8 }),
                    Some("u16") => Some(IntTypeInfo { signed: false, bits: 16 }),
                    Some("u32") => Some(IntTypeInfo { signed: false, bits: 32 }),
                    Some("u64") | Some("usize") => Some(IntTypeInfo { signed: false, bits: 64 }),
                    Some("i32") => Some(IntTypeInfo { signed: true, bits: 32 }),
                    Some("i64") => Some(IntTypeInfo { signed: true, bits: 64 }),
                    _ => Some(IntTypeInfo { signed: false, bits: 64 }),
                },
                ExprKind::Cast { ty, .. } => match ty {
                    phase_ast::CastType::Path(p) => match p.segments.last().map(|s| s.as_str()) {
                        Some("usize") | Some("u64") => Some(IntTypeInfo { signed: false, bits: 64 }),
                        Some("u32") => Some(IntTypeInfo { signed: false, bits: 32 }),
                        Some("u8") => Some(IntTypeInfo { signed: false, bits: 8 }),
                        Some("i32") => Some(IntTypeInfo { signed: true, bits: 32 }),
                        Some("i64") => Some(IntTypeInfo { signed: true, bits: 64 }),
                        _ => None,
                    },
                    _ => None,
                },
                ExprKind::Binary { lhs, rhs, .. } => {
                    self.expr_int_type(lhs).or_else(|| self.expr_int_type(rhs))
                }
                ExprKind::Unary { expr: inner, .. } => self.expr_int_type(inner),
                _ => None,
            }
        }

        fn ptr_bits(&self) -> u16 {
            self.ptr_bits
        }

        fn is_slice_len_receiver(&self, name: &str) -> bool {
            self.slices.contains(name)
        }
    }

    fn parse_expr(src: &str) -> Expr {
        let prog_src = format!("fn _t() -> usize {{ {src} }}");
        let toks = phase_lexer::tokenize(0, &prog_src).expect("lex expr");
        let prog = parse_program(&toks).expect("parse expr");
        let phase_ast::ItemBody::Fn(f) = &prog.items[0].body else {
            panic!("expected fn");
        };
        match f.body.tail.as_deref() {
            Some(TailStmt::Expr(e)) => e.clone(),
            _ => panic!("expected tail expr in `{src}`"),
        }
    }

    fn parse_while(src: &str) -> (Expr, Block) {
        let prog_src = format!("fn _t() -> () {{ {src} }}");
        let toks = phase_lexer::tokenize(0, &prog_src).expect("lex while");
        let prog = parse_program(&toks).expect("parse while");
        let phase_ast::ItemBody::Fn(f) = &prog.items[0].body else {
            panic!("expected fn");
        };
        match &f.body.stmts[0] {
            Stmt::While { cond, body, .. } => (cond.clone(), body.clone()),
            _ => panic!("expected while stmt"),
        }
    }

    fn compile_ir_opt3(src: &str) -> String {
        let toks = phase_lexer::tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let hir = phase_hir::check_program(&prog).expect("hir");
        crate::emit_llvm_ir_with_options(&prog, &hir, crate::Target::host(), "test.ph", false, 3)
            .expect("emit ir")
    }

    fn dummy_usize_ty() -> IntTypeInfo {
        IntTypeInfo {
            signed: false,
            bits: 64,
        }
    }

    #[test]
    fn positive_requires_offset_and_load32() {
        let env = MockEnv::new()
            .u64_var("off")
            .u64_var("len")
            .u64_var("i")
            .slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("off + 4usize <= buf.len()"), &env);

        assert!(st.prove_slice_window("buf", &parse_expr("off"), 1, &env));
        assert!(st.prove_slice_window("buf", &parse_expr("off + 3usize"), 1, &env));
        assert!(st.prove_slice_window("buf", &parse_expr("off"), 4, &env));
        // Off-by-one MUST fail closed!
        assert!(!st.prove_slice_window("buf", &parse_expr("off + 4usize"), 1, &env));
        assert!(!st.prove_slice_window("buf", &parse_expr("off + 1usize"), 4, &env));

        let mut st2 = WuffsBceState::new();
        st2.record_requires(&parse_expr("off + len <= buf.len()"), &env);
        st2.record_cond(&parse_expr("i < len"), &env);
        assert!(st2.prove_slice_window("buf", &parse_expr("off + i"), 1, &env));
        assert!(!st2.prove_slice_window("buf", &parse_expr("off + i + 1usize"), 1, &env));
    }

    #[test]
    fn positive_masked_and_shifted_cast_indices() {
        let env = MockEnv::new()
            .u64_var("bb")
            .u32_var("w1")
            .u8_var("b")
            .const_i("MASK", 1023)
            .slice_var("tbl")
            .slice_var("dst");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("tbl.len() >= 4096usize"), &env);
        st.record_requires(&parse_expr("dst.len() >= 1024usize"), &env);

        assert!(st.prove_slice_window("tbl", &parse_expr("(bb & 4095u64) as usize"), 1, &env));
        assert!(st.prove_slice_window("dst", &parse_expr("(bb & 1023u64) as usize"), 1, &env));
        assert!(st.prove_slice_window("dst", &parse_expr("bb & MASK"), 1, &env));
        assert!(st.prove_slice_window(
            "tbl",
            &parse_expr("2816usize + ((w1 & 255u32) as usize)"),
            1,
            &env
        ));
        assert!(st.prove_slice_window(
            "tbl",
            &parse_expr("2048usize + ((w1 >> 24u32) as usize)"),
            1,
            &env
        ));
        assert!(st.prove_slice_window("tbl", &parse_expr("b as usize"), 1, &env));

        // Mask == len (not < len) MUST stay checked!
        assert!(!st.prove_slice_window("dst", &parse_expr("(bb & 1024u64) as usize"), 1, &env));
        assert!(!st.prove_slice_window("tbl", &parse_expr("3841usize + ((w1 & 255u32) as usize)"), 1, &env));
    }

    #[test]
    fn negative_unbounded_add_wraparound_must_stay_checked() {
        // CRITICAL SOUNDNESS TEST:
        // If `p` is an unconstrained `usize`, `p + 4usize <= lim` can wrap when `p = usize::MAX - 1`!
        // `buf[p]` MUST NOT be elided!
        let env = MockEnv::new().u64_var("p").u64_var("lim").slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lim <= buf.len()"), &env);
        st.record_cond(&parse_expr("p + 4usize <= lim"), &env);

        assert!(
            !st.prove_slice_window("buf", &parse_expr("p"), 1, &env),
            "unbounded p + 4 <= lim may wrap around usize::MAX and must remain checked"
        );
        assert!(
            !st.prove_slice_window("buf", &parse_expr("p"), 4, &env),
            "unbounded p + 4 <= lim load_le32 must remain checked"
        );
    }

    #[test]
    fn positive_inductive_while_loop_prevents_wraparound() {
        // When `p` starts at `0usize` and only steps by `p = p + 4usize` inside `while p + 4usize <= lim`,
        // `p <= lim <= isize::MAX` is an inductive invariant, so `p + 4` CANNOT wrap!
        let env = MockEnv::new().u64_var("p").u64_var("lim").slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lim <= buf.len()"), &env);
        st.record_let("p", env.var_int_type("p"), &parse_expr("0usize"), &env);

        let (cond, body) = parse_while("while p + 4usize <= lim { p = p + 4usize }");
        let mut mutated = HashSet::new();
        mutated.insert("p".to_string());
        let (mut header, _after) = st.prepare_while_loop(&cond, &body, &mutated, &env);
        header.record_cond(&cond, &env);

        assert!(header.prove_slice_window("buf", &parse_expr("p"), 4, &env));
        assert!(header.prove_slice_window("buf", &parse_expr("p + 3usize"), 1, &env));
        assert!(!header.prove_slice_window("buf", &parse_expr("p + 4usize"), 1, &env));
    }

    #[test]
    fn negative_while_loop_step_exceeding_margin_stays_checked() {
        // Variable step `p += step` could wrap `p` to near `u64::MAX`, so it must stay checked.
        let env = MockEnv::new()
            .u64_var("p")
            .u64_var("lim")
            .u64_var("step")
            .slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lim <= buf.len()"), &env);
        st.record_let("p", env.var_int_type("p"), &parse_expr("0usize"), &env);

        // Variable step `p += step` could wrap `p` to near `u64::MAX`!
        let (cond, body) = parse_while("while p + 4usize <= lim { p += step }");
        let mut mutated = HashSet::new();
        mutated.insert("p".to_string());
        let (mut header, _after) = st.prepare_while_loop(&cond, &body, &mutated, &env);
        header.record_cond(&cond, &env);

        assert!(
            !header.prove_slice_window("buf", &parse_expr("p"), 1, &env),
            "variable step inside while loop could wrap p and must remain checked"
        );
    }

    #[test]
    fn positive_monotonic_decrement_loop_no_underflow() {
        // `let mut hlit = 286usize; while hlit > 257usize { hlit -= 1usize }`
        let env = MockEnv::new().u64_var("hlit").slice_var("lit_lens");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lit_lens.len() >= 286usize"), &env);
        st.record_let("hlit", env.var_int_type("hlit"), &parse_expr("286usize"), &env);

        let (cond, body) = parse_while("while hlit > 257usize { hlit -= 1usize }");
        let mut mutated = HashSet::new();
        mutated.insert("hlit".to_string());
        let (mut header, _after) = st.prepare_while_loop(&cond, &body, &mutated, &env);
        header.record_cond(&cond, &env);

        assert!(header.prove_slice_window("lit_lens", &parse_expr("hlit - 1usize"), 1, &env));
        assert!(!header.prove_slice_window("lit_lens", &parse_expr("hlit"), 1, &env));
    }

    #[test]
    fn negative_underflow_on_decrement_must_stay_checked() {
        // `while i >= 0usize { i -= 1usize }` -> can underflow when `i == 0`!
        let env = MockEnv::new().u64_var("i").slice_var("arr");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("arr.len() >= 10usize"), &env);
        st.record_let("i", env.var_int_type("i"), &parse_expr("5usize"), &env);

        let (cond, body) = parse_while("while i < 10usize { i -= 1usize }");
        let mut mutated = HashSet::new();
        mutated.insert("i".to_string());
        let (mut header, _after) = st.prepare_while_loop(&cond, &body, &mutated, &env);
        header.record_cond(&cond, &env);

        assert!(!header.prove_slice_window("arr", &parse_expr("i - 1usize"), 1, &env));
    }

    #[test]
    fn negative_signed_cast_and_negative_index_must_stay_checked() {
        let env = MockEnv::new().i32_var("s").slice_var("arr");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("arr.len() >= 32usize"), &env);

        // Only upper bound `s < 30` (could be `-1` -> `s as usize == usize::MAX`!)
        st.record_cond(&parse_expr("s < 30i32"), &env);
        assert!(!st.prove_slice_window("arr", &parse_expr("s as usize"), 1, &env));
        assert!(!st.prove_slice_window("arr", &parse_expr("s"), 1, &env));

        // Adding `s >= 0i32` makes BOTH `s` and `s as usize` provably in `[0, 29] < 32`!
        st.record_cond(&parse_expr("s >= 0i32"), &env);
        assert!(st.prove_slice_window("arr", &parse_expr("s as usize"), 1, &env));
        assert!(st.prove_slice_window("arr", &parse_expr("s"), 1, &env));
    }

    #[test]
    fn negative_mutation_invalidates_proven_bounds() {
        let env = MockEnv::new()
            .u64_var("p")
            .u64_var("lim")
            .u64_var("other")
            .slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lim <= buf.len()"), &env);
        st.record_cond(&parse_expr("p < lim"), &env);
        assert!(st.prove_slice_window("buf", &parse_expr("p"), 1, &env));

        // Arbitrary mutation `p = other` MUST invalidate `p < lim`!
        st.record_assign("p", AssignOp::Assign, &parse_expr("other"), &env);
        assert!(!st.prove_slice_window("buf", &parse_expr("p"), 1, &env));

        // Re-establish `p < lim`, then mutate `lim = other` -> MUST invalidate `p < buf.len()`!
        st.record_cond(&parse_expr("p < lim"), &env);
        assert!(st.prove_slice_window("buf", &parse_expr("p"), 1, &env));
        st.record_assign("lim", AssignOp::Assign, &parse_expr("other"), &env);
        assert!(!st.prove_slice_window("buf", &parse_expr("p"), 1, &env));
    }

    #[test]
    fn positive_branch_join_and_clamp_and_negated_early_return() {
        let env = MockEnv::new()
            .u64_var("x")
            .u64_var("len")
            .u64_var("off")
            .slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("buf.len() >= 64usize"), &env);

        // `if x > 63usize { x = 63usize }` -> join of `[63,63]` and `[0,63]` is `[0,63]`!
        let mut then_st = st.clone();
        then_st.record_cond(&parse_expr("x > 63usize"), &env);
        then_st.record_assign("x", AssignOp::Assign, &parse_expr("63usize"), &env);

        let mut else_st = st.clone();
        else_st.record_negated_cond(&parse_expr("x > 63usize"), &env);

        let joined = WuffsBceState::join(&then_st, &else_st);
        assert!(joined.prove_slice_window("buf", &parse_expr("x"), 1, &env));
        assert!(!joined.prove_slice_window("buf", &parse_expr("x + 1usize"), 1, &env));

        // Negated early-return `if len < 19usize { return false }` => `len >= 19`
        let mut st2 = WuffsBceState::new();
        st2.record_requires(&parse_expr("off + len <= buf.len()"), &env);
        st2.record_negated_cond(&parse_expr("len < 19usize"), &env);
        assert!(st2.prove_slice_window("buf", &parse_expr("off + 18usize"), 1, &env));
        assert!(!st2.prove_slice_window("buf", &parse_expr("off + 19usize"), 1, &env));
    }

    #[test]
    fn positive_switch_specialization_of_sum_bound() {
        // Pattern from `parse_json_obj`:
        // `requires lim <= buf.len()`
        // `if k0 + klen <= lim { switch klen { 6 => load_le32(buf, k0), buf[k0+4], buf[k0+5] } }`
        let env = MockEnv::new()
            .u64_var("k0")
            .u64_var("klen")
            .u64_var("lim")
            .slice_var("buf");
        let mut st = WuffsBceState::new();
        st.record_requires(&parse_expr("lim <= buf.len()"), &env);
        st.record_cond(&parse_expr("k0 <= lim"), &env);
        st.record_cond(&parse_expr("klen <= lim"), &env);
        st.record_cond(&parse_expr("k0 + klen <= lim"), &env);

        st.record_eq_const("klen", 6, &env);
        assert!(st.prove_slice_window("buf", &parse_expr("k0"), 4, &env));
        assert!(st.prove_slice_window("buf", &parse_expr("k0 + 4usize"), 1, &env));
        assert!(st.prove_slice_window("buf", &parse_expr("k0 + 5usize"), 1, &env));
        assert!(!st.prove_slice_window("buf", &parse_expr("k0 + 6usize"), 1, &env));
    }

    #[test]
    fn positive_for_loop_and_const_array() {
        let env = MockEnv::new().u64_var("i").const_i("N", 16);
        let mut st = WuffsBceState::new();
        let mutated = HashSet::new();
        st.record_for_loop(
            "i",
            &parse_expr("0usize"),
            &parse_expr("N"),
            false,
            dummy_usize_ty(),
            &mutated,
            &env,
        );
        assert!(st.prove_const_window(&parse_expr("i"), 1, 16, &env));
        assert!(!st.prove_const_window(&parse_expr("i + 1usize"), 1, 16, &env));
        assert!(st.prove_const_window(&parse_expr("i + 1usize"), 1, 17, &env));
        let _ = Span::default();
    }

    #[test]
    fn e2e_ir_elides_proven_checks_and_emits_assume() {
        let src = r#"
fn safe_scan(buf: &[u8], tbl: &[u32], off: usize, len: usize) -> u32
requires off + len <= buf.len() && tbl.len() >= 4096usize
{
  let mut acc: u32 = 0u32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u32 = load_le32(buf, off + i)
    acc = acc ^ tbl[2816usize + ((w & 255u32) as usize)]
    acc = acc ^ tbl[2048usize + ((w >> 24u32) as usize)]
    i = i + 4usize
  }
  while i < len {
    acc = acc ^ tbl[(buf[off + i] as usize)]
    i = i + 1usize
  }
  acc
}
"#;
        let ir = compile_ir_opt3(src);
        assert!(ir.contains("@llvm.assume("), "expected @llvm.assume from requires");
        assert!(
            !ir.contains("bb.idx_oob_"),
            "expected all proven slice index checks to be elided:\n{ir}"
        );
        assert!(
            !ir.contains("bb.re_ld_oob_"),
            "expected proven load_le32 check to be elided:\n{ir}"
        );
    }

    #[test]
    fn e2e_ir_preserves_checks_on_wraparound_negative_and_mutation() {
        let src = r#"
fn wrap_bad(buf: &[u8], p: usize, lim: usize) -> u8
requires lim <= buf.len()
{
  if p + 4usize <= lim {
    return buf[p]
  }
  0u8
}

fn neg_bad(buf: &[u8], s: i32) -> u8
requires buf.len() >= 16usize
{
  if s < 16i32 {
    return buf[s as usize]
  }
  0u8
}

fn mut_bad(buf: &[u8], lim: usize, x: usize) -> u8
requires lim <= buf.len()
{
  let mut p: usize = 0usize
  if p < lim {
    p = x
    return buf[p]
  }
  0u8
}
"#;
        let ir = compile_ir_opt3(src);
        let oob_count = ir.matches("bb.idx_oob_").count();
        // Each checked bounds check emits bb.idx_oob_ twice (branch + label) => >= 6 occurrences for 3 functions!
        assert!(
            oob_count >= 6,
            "expected all 3 unsafe functions to retain runtime bounds checks (got {oob_count} idx_oob refs):\n{ir}"
        );
    }

    #[test]
    fn e2e_ir_min_and_symbolic_lower_bound_loop() {
        let src = r#"
fn slice_cmp_test(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> i32
requires ao + al <= a.len() && bo + bl <= b.len()
{
  let m: usize = if al < bl { al } else { bl }
  let mut i: usize = 0usize
  while i < m {
    if a[ao + i] != b[bo + i] { return 1i32 }
    i = i + 1usize
  }
  0i32
}

fn scan_key_load32(buf: &[u8], start: usize, lim: usize) -> u32
requires lim <= buf.len()
{
  if start >= lim { return 0u32 }
  let k0: usize = start + 1usize
  let mut k1: usize = k0
  while k1 < lim {
    if buf[k1] == 34u8 { break }
    k1 = k1 + 1usize
  }
  if k1 >= lim { return 0u32 }
  let klen: usize = k1 - k0
  if k0 + klen <= lim {
    if klen == 4usize {
      return load_le32(buf, k0)
    }
  }
  0u32
}
"#;
        let ir = compile_ir_opt3(src);
        assert!(
            !ir.contains("bb.idx_oob_"),
            "expected slice_cmp_test and scan_key_load32 to elide all slice checks:\n{ir}"
        );
        assert!(
            !ir.contains("bb.re_ld_oob_"),
            "expected scan_key_load32 load_le32 check to be elided:\n{ir}"
        );
    }

    #[test]
    fn w466_while_unroll_copy_elides_all_12_bounds_checks() {
        let src = r#"
pub fn unroll_while_copy(base: &[u8], dst: &mut [u8], size: usize) -> i32
  requires size >= 21usize && size <= 177usize && base.len() >= 31329usize && dst.len() >= 31329usize
{
  for y in 0usize..size {
    let row: usize = y * size
    let mut x: usize = 0usize
    while x + 6usize <= size {
      let i0: usize = row + x
      dst[i0] = base[i0]
      dst[i0 + 1usize] = base[i0 + 1usize]
      dst[i0 + 2usize] = base[i0 + 2usize]
      dst[i0 + 3usize] = base[i0 + 3usize]
      dst[i0 + 4usize] = base[i0 + 4usize]
      dst[i0 + 5usize] = base[i0 + 5usize]
      x = x + 6usize
    }
  }
  0i32
}
"#;
        let ir = compile_ir_opt3(src);
        assert!(
            !ir.contains("bb.idx_oob_"),
            "expected unroll_while_copy to elide all 12 slice bounds checks:\n{ir}"
        );
        assert!(
            !ir.contains("index out of bounds"),
            "expected zero index-out-of-bounds traps in unroll_while_copy:\n{ir}"
        );
    }

    #[test]
    fn w486_transitive_slice_min_len_positive_and_negative() {
        let pos_src = r#"
pub fn req_order(buf: &mut [u8], cap: usize) -> u8
  requires cap <= buf.len()
  requires cap >= 16usize
{
  buf[0usize] = 65u8
  return buf[15usize]
}

pub fn multi_hop(buf: &mut [u8], a: usize, b: usize) -> u8
  requires a <= b
  requires b <= buf.len()
  requires a >= 16usize
{
  return buf[0usize]
}

pub fn multi_hop_fwd(buf: &mut [u8], a: usize, b: usize) -> u8
  requires a >= 16usize
  requires a <= b
  requires b <= buf.len()
{
  return buf[15usize]
}

pub fn shifted_contract(buf: &mut [u8], a: usize) -> u8
  requires a + 4usize <= buf.len()
  requires a >= 12usize
{
  return buf[15usize]
}

pub fn signed_nonneg(buf: &mut [u8], n: i64) -> u8
  requires n <= buf.len()
  requires n >= 16i64
{
  return buf[0usize]
}
"#;
        let ir = compile_ir_opt3(pos_src);
        assert!(
            !ir.contains("bb.idx_oob_"),
            "expected transitive requires proofs to elide all bounds checks:\n{ir}"
        );

        let neg_cases = [
            (
                "missing_lower_bound",
                "pub fn f(buf: &[u8], cap: usize) -> u8 requires cap <= buf.len() { buf[0usize] }",
            ),
            (
                "reversed_guard",
                "pub fn f(buf: &[u8], cap: usize) -> u8 requires cap >= buf.len() requires cap >= 16usize { buf[0usize] }",
            ),
            (
                "off_by_one",
                "pub fn f(buf: &[u8], cap: usize) -> u8 requires cap <= buf.len() requires cap >= 16usize { buf[16usize] }",
            ),
            (
                "signed_negative",
                "pub fn f(buf: &[u8], n: i64) -> u8 requires n <= buf.len() requires n >= -16i64 { buf[0usize] }",
            ),
        ];
        for (name, src) in neg_cases {
            let neg_ir = compile_ir_opt3(src);
            assert!(
                neg_ir.contains("bb.idx_oob_"),
                "soundness regression: {name} MUST retain bb.idx_oob_:\n{neg_ir}"
            );
        }
    }

    #[test]
    fn w486_fixed_array_len_guard_positive_and_negative() {
        let pos_src = r#"
pub fn local_arr(n: usize) -> u8 {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  if n < digits.len() {
    digits[n] = 42u8
    return digits[n]
  }
  0u8
}

pub fn local_arr_via_alias(n: usize) -> u8 {
  let digits: [u8; 8] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8]
  let cap: usize = digits.len()
  if n < cap {
    return digits[n]
  }
  0u8
}

pub fn ref_arr(arr: &[u8; 8], i: usize) -> u8 {
  if i < arr.len() {
    return arr[i]
  }
  0u8
}
"#;
        let ir = compile_ir_opt3(pos_src);
        assert!(
            !ir.contains("bb.idx_oob_"),
            "expected fixed-array len guards to elide all bounds checks:\n{ir}"
        );

        let neg_cases = [
            (
                "arr_off_by_one",
                r#"
pub fn f(n: usize) -> u8 {
  let digits: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
  if n <= digits.len() { return digits[n] }
  0u8
}
"#,
            ),
            (
                "arr_signed_negative_idx",
                r#"
pub fn f(i: i32) -> u8 {
  let digits: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
  if i < digits.len() { return digits[i] }
  0u8
}
"#,
            ),
            (
                "arr_unproven_idx",
                r#"
pub fn f(i: usize) -> u8 {
  let digits: [u8; 4] = [1u8, 2u8, 3u8, 4u8]
  return digits[i]
}
"#,
            ),
        ];
        for (name, src) in neg_cases {
            let neg_ir = compile_ir_opt3(src);
            assert!(
                neg_ir.contains("bb.idx_oob_"),
                "soundness regression: {name} MUST retain bb.idx_oob_:\n{neg_ir}"
            );
        }
    }

    #[test]
    fn w486_signed_negative_cycle_terminates_cleanly() {
        let mut st = WuffsBceState::new();
        let env = MockEnv::new().u64_var("a").u64_var("b");
        st.add_diff_le(Atom::Var("a".into()), Atom::Var("b".into()), 0);
        st.add_diff_le(Atom::Var("b".into()), Atom::Var("a".into()), -1);
        st.add_diff_le(Atom::Var("b".into()), Atom::SliceLen("buf".into()), 0);
        st.tighten_interval("a", Interval { lo: 16, hi: 100 }, &env);
        // Bounded BFS finishes without looping; `b` stays within `[16, u64::MAX]`.
        assert!(st.var_interval("b", &env).unwrap().lo >= 16);
    }

    #[test]
    fn negative_non_slice_struct_len_receiver_rejected() {
        // `s` is NOT registered as a slice receiver (e.g. a user struct with `.len: i64` or `.len: usize`).
        let env = MockEnv::new().slice_var("buf");
        let mut st = WuffsBceState::new();
        assert_eq!(WuffsBceState::extract_slice_len_name(&parse_expr("s.len"), &env), None);
        assert_eq!(WuffsBceState::extract_slice_len_name(&parse_expr("s.len()"), &env), None);
        assert_eq!(WuffsBceState::extract_slice_len_name(&parse_expr("buf.len"), &env), Some("buf"));
        assert_eq!(WuffsBceState::extract_slice_len_name(&parse_expr("buf.len()"), &env), Some("buf"));
        // `eval_interval(s.len)` MUST NOT assume `[0, isize::MAX]`.
        assert_eq!(st.eval_interval(&parse_expr("s.len"), &env), None);
        assert_eq!(st.eval_interval(&parse_expr("s.len()"), &env), None);
        // `requires s.len >= 16` MUST NOT populate `slice_min_len["s"]`.
        st.record_requires(&parse_expr("s.len >= 16usize"), &env);
        assert!(!st.slice_min_len.contains_key("s"));
        // `let x = s.len` MUST NOT mark `x` as `bounded_by_slice` or `x == SliceLen("s")`.
        st.record_let("x", env.var_int_type("x"), &parse_expr("s.len"), &env);
        assert!(!st.bounded_by_slice.contains("x"));
        assert!(st.query_diff_le(&Atom::Var("x".into()), &Atom::SliceLen("s".into())).is_none());
        // Valid slice still works.
        st.record_requires(&parse_expr("buf.len >= 16usize"), &env);
        assert_eq!(st.slice_min_len.get("buf").copied(), Some(16));
    }

    #[test]
    fn cond_mutating_guards_and_shadowed_loops_do_not_elide() {
        let neg_cases = [
            (
                "facts_cond_bumps",
                r#"
fn bump(p: &mut usize) -> bool { *p = 77; true }
pub fn f() -> i64 {
  let a: [i64; 4] = [1, 2, 3, 4]
  let mut i: usize = 1
  if i < 4 && bump(&mut i) { return a[i] }
  0
}
"#,
            ),
            (
                "facts_cond_bumps_slice",
                r#"
fn bump(p: &mut usize) -> bool { *p = 77; true }
pub fn f(a: &[i64]) -> i64 {
  let mut i: usize = 1
  if i < a.len && bump(&mut i) { return a[i] }
  0
}
"#,
            ),
            (
                "facts_or_guard",
                r#"
fn bump(p: &mut usize) -> bool { *p = 77; false }
pub fn f() -> i64 {
  let a: [i64; 4] = [1, 2, 3, 4]
  let mut i: usize = 1
  if i >= 4 || bump(&mut i) { return 1 }
  a[i]
}
"#,
            ),
            (
                "facts_param_slice_shadow",
                r#"
pub fn f(a: &[i64], ix: &[usize], i: usize) -> i64 {
  let mut s: i64 = 0
  if i < a.len {
    for i in ix { s = s + a[i] }
  }
  s
}
"#,
            ),
            (
                "facts_parreduce_shadow",
                r#"
pub fn f() -> i64 {
  let a: [i64; 4] = [1, 2, 3, 4]
  let i: usize = 2
  let k: i64 = a[i]
  let s: i64 = par reduce(+, 0) for i in 0..9 { a[i] }
  s + k
}
"#,
            ),
            (
                "cond_or_mutating_then",
                r#"
fn bump(p: &mut usize) -> bool { *p = 77; true }
pub fn f(a: &[i64]) -> i64 {
  let mut i: usize = 1
  if i < a.len {
    if i < 2 || bump(&mut i) { return a[i] }
  }
  0
}
"#,
            ),
        ];
        for (name, src) in neg_cases {
            let neg_ir = compile_ir_opt3(src);
            assert!(
                neg_ir.contains("bb.idx_oob_"),
                "soundness regression: {name} MUST retain bb.idx_oob_:\n{neg_ir}"
            );
        }
    }

    #[test]
    fn non_mutating_and_or_guards_still_elide() {
        let pos_cases = [
            (
                "and_guard_pure_flag",
                r#"
pub fn f(a: &[i64], i: usize, flag: bool) -> i64 {
  if i < a.len && flag { return a[i] }
  0
}
"#,
            ),
            (
                "or_guard_pure_flag",
                r#"
pub fn f(a: &[i64], i: usize, flag: bool) -> i64 {
  if i >= a.len || flag { return 0 }
  a[i]
}
"#,
            ),
        ];
        for (name, src) in pos_cases {
            let pos_ir = compile_ir_opt3(src);
            assert!(
                !pos_ir.contains("bb.idx_oob_"),
                "BCE regression: {name} MUST still elide bb.idx_oob_:\n{pos_ir}"
            );
        }
    }

    #[test]
    fn cast_and_binop_do_not_leak_int_hint_into_float_branch_and_par_for_mut_array_by_ptr() {
        let float_branch_src = r#"
pub fn f(x: f64) -> i64 {
  ((if x < 0.0 { -x } else { x }) * 10.0 + 0.5) as i64
}
"#;
        let ir = compile_ir_opt3(float_branch_src);
        assert!(
            ir.contains("fptosi"),
            "float branch inside i64 cast must remain float until fptosi:\n{ir}"
        );

        let par_mut_src = r#"
struct S { k: i32, d: [i32; 4] }
pub fn f_arr(a: &[i32]) -> i64 {
  let mut loc: [i32; 8] = [1i32; 8]
  par for i in 0usize..4usize { loc[i] = a[i] }
  loc[0usize] as i64
}
pub fn f_struct(a: &[i32]) -> i64 {
  let mut s: S = S(1i32, [1i32; 4])
  par for i in 0usize..4usize { s.d[i] = a[i] }
  s.d[0usize] as i64
}
"#;
        let pir = compile_ir_opt3(par_mut_src);
        assert!(
            !pir.contains("store [8 x i32] %cap_") && !pir.contains("store %struct.S %cap_"),
            "mutated Array/Struct in par for must not copy by value in worker:\n{pir}"
        );

        let fn_ptr_src = r#"
fn cb(ctx: *mut u8, idx: usize) {}
pub fn get_cb() -> *u8 { cb as *u8 }
"#;
        let fir = compile_ir_opt3(fn_ptr_src);
        assert!(
            fir.contains("@cb"),
            "function-pointer cast `cb as *u8` must preserve ptr hint and emit @cb:\n{fir}"
        );
    }

    #[test]
    fn shadowed_bindings_do_not_pollute_outer_mutated_and_and_or_intersect_proven_maps() {
        let src = r#"
pub fn f_shadow(a: &[i64], n: usize) -> i64 {
  let x = 0usize
  let mut acc = 0i64
  if n > 0usize {
    let mut x = 0usize
    x = 1usize
    acc = x as i64
  }
  for x in 0usize..1usize {
    acc = acc + x as i64
  }
  acc + a[x]
}
"#;
        let tok = phase_lexer::tokenize(0, src).expect("lex shadow");
        let prog = phase_parser::parse_program(&tok).expect("parse shadow");
        let body = match &prog.items[0].body {
            phase_ast::ItemBody::Fn(f) => &f.body,
            _ => panic!("expected fn"),
        };
        let if_then_body = match &body.stmts[2] {
            phase_ast::Stmt::Tail(phase_ast::TailStmt::Expr(e)) => match &e.kind {
                phase_ast::ExprKind::If { then_block, .. } => then_block,
                _ => panic!("expected if expr"),
            },
            _ => panic!("expected if stmt"),
        };
        let mut mut_no_idx = HashSet::new();
        WuffsBceState::collect_block_mutated_vars_no_index(if_then_body, &mut mut_no_idx);
        assert!(
            !mut_no_idx.contains("x"),
            "inner let shadow of `x` must not mark outer `x` mutated: {mut_no_idx:?}"
        );
        assert!(
            mut_no_idx.contains("acc"),
            "real outer mutation `acc` must be reported: {mut_no_idx:?}"
        );
        let for_body = match &body.stmts[3] {
            phase_ast::Stmt::For { body, .. } => body,
            _ => panic!("expected for stmt"),
        };
        let mut for_mut = HashSet::new();
        WuffsBceState::collect_block_mutated_vars_no_index(for_body, &mut for_mut);
        assert!(!for_mut.contains("x"), "for var `x` must not mark outer `x`: {for_mut:?}");
        assert!(for_mut.contains("acc"), "outer `acc` mutated inside for: {for_mut:?}");

        let src_idx = r#"
pub fn f_idx(a: &mut [i64]) {
  a[0usize] = 1i64
}
"#;
        let t2 = phase_lexer::tokenize(0, src_idx).expect("lex idx");
        let p2 = phase_parser::parse_program(&t2).expect("parse idx");
        let b2 = match &p2.items[0].body {
            phase_ast::ItemBody::Fn(f) => &f.body,
            _ => panic!("expected fn"),
        };
        let mut m_idx = HashSet::new();
        let mut m_no_idx = HashSet::new();
        WuffsBceState::collect_block_mutated_vars(b2, &mut m_idx);
        WuffsBceState::collect_block_mutated_vars_no_index(b2, &mut m_no_idx);
        assert!(m_idx.contains("a"), "peel_index=true must record `a`");
        assert!(!m_no_idx.contains("a"), "peel_index=false must preserve slice length on `a[0] = 1`");

        let src_and = r#"
fn bump(p: &mut usize) -> bool {
  *p = *p + 10usize
  true
}
pub fn f_and(a: &[i64], i: &mut usize) -> i64 {
  if *i < a.len && bump(i) {
    a[*i]
  } else {
    0i64
  }
}
"#;
        let ir = compile_ir_opt3(src_and);
        assert!(
            ir.contains("index out of bounds") || ir.contains("phase_trap"),
            "mutating index in `&&` RHS must retain bounds check:\n{ir}"
        );
    }

    #[test]
    fn test_wave24_slice_min_len_sym_order_independent() {
        // Order-independent propagation for w491_tighten_slice_min_len_asym.ph:
        // all 4 callers of tighten_slice_min_len propagate via propagate_lower_bound_from.
        let src_pos = r#"
pub fn slice_le_then_min(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() >= 16usize
{
  return s2[15usize]
}
pub fn min_then_slice_le(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() >= 16usize
  requires s1.len() <= s2.len()
{
  return s2[15usize]
}
pub fn slice_le_then_eq(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() == 16usize
{
  return s2[15usize]
}
pub fn eq_then_slice_le(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() == 16usize
  requires s1.len() <= s2.len()
{
  return s2[15usize]
}
"#;
        let ir_pos = compile_ir_opt3(src_pos);
        assert!(
            !ir_pos.contains("index out of bounds"),
            "expected all 4 order-independent slice_min_len cases elided:\n{ir_pos}"
        );
        assert_eq!(
            ir_pos.matches("getelementptr inbounds nuw i8,").count(),
            4,
            "expected 4 elided s2[15] GEPs:\n{ir_pos}"
        );

        let src_neg_oob = r#"
pub fn neg_slice_le_off_by_one(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() <= s2.len()
  requires s1.len() >= 16usize
{
  return s2[16usize]
}
"#;
        let ir_oob = compile_ir_opt3(src_neg_oob);
        assert!(
            ir_oob.contains("index out of bounds"),
            "off-by-one s2[16] must retain bounds check:\n{ir_oob}"
        );

        let src_neg_dir = r#"
pub fn neg_slice_ge_wrong_dir(s1: &[u8], s2: &[u8]) -> u8
  requires s1.len() >= s2.len()
  requires s1.len() >= 16usize
{
  return s2[0usize]
}
"#;
        let ir_dir = compile_ir_opt3(src_neg_dir);
        assert!(
            ir_dir.contains("index out of bounds"),
            "reversed s1.len() >= s2.len() must retain bounds check:\n{ir_dir}"
        );
    }
}
