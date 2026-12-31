//! Loops that count or add up whole numbers, in vector instructions, with every overflow stop kept.
//!
//! `s = s + x` stops the program when it overflows. LLVM can't put a loop with such a stop in vector
//! registers, so a plain sum ran one number at a time. Here the loop is cut into blocks:
//!
//! 1. Before a block, a few compares show that no step in it can overflow or read outside a list. The
//!    room left in `s`, the types of what is added, and the length of the block are enough for that.
//! 2. The block adds into fresh totals without checks, in the narrowest type that always fits. Where
//!    that type is narrow, each lane of a vector keeps a total of its own, so a block can be as long as
//!    one lane allows: 255 groups of 64 for a count in bytes. The lanes are widened before they are added.
//! 3. Where the types allow numbers too big for step 1, the block also gathers the bits of everything
//!    it adds. If they turn out too big, its total is thrown away.
//! 4. Whatever was not shown safe runs in the careful loop, which is the ordinary checked code from that
//!    position on. So an overflow or a bad index still stops at the same line, after the same steps.
//!
//! Only loops whose body has no effect besides these sums qualify, so a block can be thrown away.
//! Everything else is left as it was.
use super::*;
use super::wuffs_bce::Interval;

/// Below this many steps left, the careful loop is as fast.
const MIN_STEPS: i64 = 32;
/// Longest block where the bits of what is added are gathered.
const GATHER_BLOCK: i128 = 1024;
const MAX_BLOCK: i128 = 1 << 20;
/// Bytes of list handled at once when every lane keeps its own total: four registers of 16.
const GROUP_BYTES: usize = 64;
/// Fewer groups than this before a lane is full: adding up the lanes costs more than narrow lanes save.
const MIN_GROUPS: i128 = 8;
/// A total for every this many steps costs next to nothing. LLVM may cut such a loop as it likes.
const LONG_BLOCK: i128 = 1 << 14;
/// More work than this per step rarely gains anything.
const MAX_NODES: usize = 96;

type N = usize;

const BOOL: IntTypeInfo = IntTypeInfo { signed: false, bits: 1 };
const WIDE: i128 = i64::MAX as i128;

/// Where the loop variable comes from.
pub(super) enum SumLoop<'a> {
    /// `for i in start..end`
    Range { var: &'a str, start: &'a Expr, end: &'a Expr, ty: ValType },
    /// `for x in list`, and `for i, x in list`
    Each { var: &'a str, pair: Option<&'a str>, data: &'a str, len: &'a str, elem: &'a ValType },
    /// `while i < end { ...; i = i + 1 }`
    While { cond: &'a Expr },
}

/// A value that stays the same through the loop. All are worked out once, in 64 bits, before it.
#[derive(Clone, PartialEq)]
enum Fixed {
    Expr(Expr, IntTypeInfo),
    Op(BinOp, Box<Fixed>, Box<Fixed>, IntTypeInfo),
    Lit(i128),
}

/// The loop position plus things that stay the same. Checked before the loop at both ends.
#[derive(Clone, PartialEq)]
struct Pos {
    plus: Vec<usize>,
    add: i64,
}

#[derive(Clone, PartialEq)]
enum Kind {
    Lit(i128),
    Fixed(usize),
    Pos(Pos),
    Elem(usize, Pos),
    Cast(N),
    /// An LLVM instruction on two values of one type.
    Op(&'static str, N, N),
    Cmp(BinOp, N, N),
    Pick(N, N, N),
}

#[derive(Clone, PartialEq)]
struct Node {
    kind: Kind,
    ty: IntTypeInfo,
    range: Interval,
}

/// A value and its type. A number without a suffix takes the type of what it meets.
#[derive(Clone, Copy)]
struct Val {
    node: N,
    typed: bool,
}

enum List {
    Place(Expr),
    View(String, String),
}

struct Sum {
    name: String,
    ty: IntTypeInfo,
    /// What is added each step, each at most once per step.
    parts: Vec<N>,
    lo: i128,
    hi: i128,
    minus: Vec<bool>,
}

impl Sum {
    /// A whole block of numbers up to this size adds up to at most a quarter of the type.
    fn trusted(&self) -> i128 {
        self.room() / (GATHER_BLOCK * self.parts.len().next_power_of_two() as i128)
    }

    /// How far a block may move the sum, up or down, once the check before it has passed.
    fn room(&self) -> i128 {
        1i128 << (self.ty.bits - 2)
    }

    /// The most one step can move the sum, up or down.
    fn most(&self) -> i128 {
        self.hi.max(-self.lo).max(1)
    }

    /// How many steps always fit in a total of this many bits that starts at 0.
    fn steps_in(&self, bits: u16) -> i128 {
        if bits == self.ty.bits {
            // The sum's own type: half the room is left for what it already holds.
            let free = bits - 1 - u16::from(self.ty.signed);
            return ((1i128 << free) - 1) / self.most();
        }
        let (top, bottom) = if self.lo < 0 { ((1i128 << (bits - 1)) - 1, 1i128 << (bits - 1)) } else { ((1i128 << bits) - 1, 0) };
        // Each side only limits a loop that moves that way.
        let (up, down) = (top / self.hi.max(1), bottom / (-self.lo).max(1));
        match (self.hi > 0, self.lo < 0) {
            (true, true) => up.min(down),
            (false, true) => down,
            _ => up,
        }
    }
}

/// How one sum is kept inside a block.
struct Lane {
    bits: u16,
    gather: bool,
}

/// One way to run blocks. The next stage takes over when too few steps are left for a block.
struct Stage {
    /// Steps taken at once, each with totals of its own. With 1, there is one total and LLVM cuts the loop.
    group: usize,
    lanes: Vec<Lane>,
    /// Most steps in a block, a whole number of groups.
    block: i128,
    /// Fewest steps worth a block.
    least: i64,
}

/// What every block of a loop needs to know.
struct Around<'p> {
    at_slot: &'p str,
    end: &'p str,
    fixed: &'p [String],
    lists: &'p [(String, String)],
    /// Where each sum is kept.
    sums: &'p [String],
    careful: &'p str,
}

pub(super) struct SumPlan {
    start: Fixed,
    end: Fixed,
    loop_ty: IntTypeInfo,
    /// The variable of a `while`, which the program sees after the loop.
    outer_var: Option<String>,
    fixed: Vec<(Fixed, IntTypeInfo)>,
    lists: Vec<(List, ValType)>,
    /// Positions and the type each has to fit.
    spots: Vec<(Pos, IntTypeInfo)>,
    nodes: Vec<Node>,
    sums: Vec<Sum>,
    stages: Vec<Stage>,
}

impl SumPlan {
    /// Whether this value needs the loop position itself, not only what a list holds there.
    fn uses_pos(&self, n: N) -> bool {
        match &self.nodes[n].kind {
            Kind::Pos(_) => true,
            Kind::Lit(_) | Kind::Fixed(_) | Kind::Elem(..) => false,
            Kind::Cast(a) => self.uses_pos(*a),
            Kind::Op(_, a, b) | Kind::Cmp(_, a, b) => self.uses_pos(*a) || self.uses_pos(*b),
            Kind::Pick(c, a, b) => self.uses_pos(*c) || self.uses_pos(*a) || self.uses_pos(*b),
        }
    }
}

/// `i8`, or `<64 x i8>` for a group.
fn group_ty(group: usize, bits: u16) -> String {
    if group == 1 { format!("i{bits}") } else { format!("<{group} x i{bits}>") }
}

/// The same number in every lane.
fn group_lit(group: usize, bits: u16, v: &str) -> String {
    if group == 1 { v.to_string() } else if v == "0" { "zeroinitializer".into() } else { format!("<{}>", vec![format!("i{bits} {v}"); group].join(", ")) }
}

struct Reader<'e, 'a> {
    fe: &'e mut FnEmitter<'a>,
    plan: SumPlan,
    locals: HashMap<String, Option<(N, IntTypeInfo)>>,
    var: Option<String>,
    read_outside: HashSet<String>,
    /// What the conditions around the current code say about a value.
    known: Vec<(N, Interval)>,
    budget: usize,
}

fn one_name(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(&p.segments[0]),
        _ => None,
    }
}

fn int_ty(ty: &ValType) -> Option<IntTypeInfo> {
    FnBceEnv::val_ty_int(ty).filter(|t| matches!(t.bits, 8 | 16 | 32 | 64))
}

fn fits(r: Interval, ty: IntTypeInfo) -> bool {
    r.lo >= ty.min_val() && r.hi <= ty.max_val()
}

impl Reader<'_, '_> {
    fn node(&mut self, kind: Kind, ty: IntTypeInfo, range: Interval) -> Option<N> {
        let n = Node { kind, ty, range };
        if let Some(at) = self.plan.nodes.iter().position(|m| *m == n) {
            return Some(at);
        }
        if self.plan.nodes.len() >= MAX_NODES {
            return None;
        }
        self.plan.nodes.push(n);
        Some(self.plan.nodes.len() - 1)
    }

    fn typed(&mut self, kind: Kind, ty: IntTypeInfo, range: Interval) -> Option<Val> {
        self.node(kind, ty, range).map(|node| Val { node, typed: true })
    }

    fn range(&self, n: N) -> Interval {
        let mut r = self.plan.nodes[n].range;
        for (m, k) in &self.known {
            if *m == n {
                // Two conditions that can't both hold: this code never runs, any range is right.
                r = r.intersect(*k).unwrap_or(r);
            }
        }
        r
    }

    /// Gives a bare number the type it is used with.
    fn as_ty(&mut self, v: Val, ty: IntTypeInfo) -> Option<N> {
        if v.typed {
            return (self.plan.nodes[v.node].ty == ty).then_some(v.node);
        }
        let Kind::Lit(x) = self.plan.nodes[v.node].kind else { return None };
        if !fits(Interval::exact(x), ty) {
            return None;
        }
        self.node(Kind::Lit(x), ty, Interval::exact(x))
    }

    fn pair(&mut self, a: Val, b: Val) -> Option<(N, N, IntTypeInfo)> {
        let ty = match (a.typed, b.typed) {
            (true, _) => self.plan.nodes[a.node].ty,
            (false, true) => self.plan.nodes[b.node].ty,
            (false, false) => return None,
        };
        Some((self.as_ty(a, ty)?, self.as_ty(b, ty)?, ty))
    }

    fn fixed(&mut self, f: Fixed, ty: IntTypeInfo) -> Option<Val> {
        let at = match self.plan.fixed.iter().position(|(g, t)| *g == f && *t == ty) {
            Some(at) => at,
            None => {
                self.plan.fixed.push((f, ty));
                self.plan.fixed.len() - 1
            }
        };
        let lo = ty.min_val();
        self.typed(Kind::Fixed(at), ty, Interval { lo, hi: ty.max_val().min(WIDE) })
    }

    fn pos(&mut self, p: Pos, ty: IntTypeInfo) -> Option<Val> {
        if !self.plan.spots.iter().any(|(q, t)| *q == p && *t == ty) {
            self.plan.spots.push((p.clone(), ty));
        }
        self.typed(Kind::Pos(p), ty, Interval { lo: 0, hi: ty.max_val().min(WIDE) })
    }

    /// An expression made only of things the loop doesn't change. `None` when it isn't one.
    fn read_fixed(&mut self, e: &Expr) -> Option<(Fixed, Option<IntTypeInfo>)> {
        match &e.kind {
            ExprKind::Literal(Literal::Int { value, suffix, .. }) => {
                let v = i128::try_from(*value).ok().filter(|v| *v <= WIDE)?;
                let ty = match suffix {
                    Some(_) => Some(self.expr_ty(e)?),
                    None => None,
                };
                Some((Fixed::Lit(v), ty))
            }
            ExprKind::Path(_) => {
                let name = one_name(e)?;
                if self.locals.contains_key(name) || self.var.as_deref() == Some(name) {
                    return None;
                }
                if let Some(lv) = self.fe.lookup_var(name) {
                    let ty = int_ty(&lv.ty)?;
                    self.read_outside.insert(name.to_string());
                    return Some((Fixed::Expr(e.clone(), ty), Some(ty)));
                }
                let v = *self.fe.mod_emit.consts_int.get(name)?;
                Some((Fixed::Lit(i128::from(v)), None))
            }
            ExprKind::FieldAccess { .. } | ExprKind::Call { .. } => {
                let env = FnBceEnv {
                    vars: &self.fe.vars,
                    consts_int: &self.fe.mod_emit.consts_int,
                    hir_node_types: &self.fe.hir.node_types,
                    expr_vals: &self.fe.expr_vals,
                    ptr_bits: self.fe.mod_emit.tctx.target.ptr_bits(),
                };
                let name = WuffsBceState::extract_slice_len_name(e, &env)?.to_string();
                if self.locals.contains_key(&name) || self.var.as_deref() == Some(&name) {
                    return None;
                }
                let ty = int_ty(&self.fe.usize_ty())?;
                Some((Fixed::Expr(e.clone(), ty), Some(ty)))
            }
            ExprKind::Binary { op: op @ (BinOp::Add | BinOp::Sub | BinOp::Mul), lhs, rhs } => {
                let (a, at) = self.read_fixed(lhs)?;
                let (b, bt) = self.read_fixed(rhs)?;
                let ty = match (at, bt) {
                    (Some(x), Some(y)) if x == y => x,
                    (Some(x), None) | (None, Some(x)) => x,
                    _ => return None,
                };
                Some((Fixed::Op(*op, Box::new(a), Box::new(b), ty), Some(ty)))
            }
            // To a type at least as wide. Below 0 doesn't fit one without a sign, and the check says so.
            ExprKind::Cast { expr, ty } => {
                let to = int_ty(&self.fe.mod_emit.tctx.from_cast_type(ty))?;
                let (f, from) = self.read_fixed(expr)?;
                match from {
                    Some(from) if from == to => Some((f, Some(to))),
                    Some(from) if from.bits > to.bits => None,
                    _ => Some((Fixed::Op(BinOp::Add, Box::new(f), Box::new(Fixed::Lit(0)), to), Some(to))),
                }
            }
            _ => None,
        }
    }

    fn expr_ty(&self, e: &Expr) -> Option<IntTypeInfo> {
        let env = FnBceEnv {
            vars: &self.fe.vars,
            consts_int: &self.fe.mod_emit.consts_int,
            hir_node_types: &self.fe.hir.node_types,
            expr_vals: &self.fe.expr_vals,
            ptr_bits: self.fe.mod_emit.tctx.target.ptr_bits(),
        };
        env.expr_int_type(e).filter(|t| matches!(t.bits, 8 | 16 | 32 | 64))
    }

    fn list(&mut self, target: &Expr) -> Option<(usize, IntTypeInfo)> {
        let name = one_name(target)?;
        if self.locals.contains_key(name) || self.var.as_deref() == Some(name) {
            return None;
        }
        let ty = match &self.fe.lookup_var(name)?.ty {
            ValType::Ref { inner, .. } => (**inner).clone(),
            ty => ty.clone(),
        };
        let elem = match &ty {
            ValType::Slice { elem, .. } | ValType::Array { elem, .. } => int_ty(elem)?,
            ValType::Str => IntTypeInfo { signed: false, bits: 8 },
            _ => return None,
        };
        let known = self.plan.lists.iter().position(|(l, _)| matches!(l, List::Place(p) if one_name(p) == Some(name)));
        let at = known.unwrap_or_else(|| {
            self.plan.lists.push((List::Place(target.clone()), ty));
            self.plan.lists.len() - 1
        });
        Some((at, elem))
    }

    fn arith(&mut self, op: BinOp, a: Val, b: Val) -> Option<Val> {
        // Two bare numbers: work them out.
        if let (false, false, Kind::Lit(x), Kind::Lit(y)) =
            (a.typed, b.typed, &self.plan.nodes[a.node].kind, &self.plan.nodes[b.node].kind)
        {
            let v = match op {
                BinOp::Add => x.checked_add(*y)?,
                BinOp::Sub => x.checked_sub(*y)?,
                BinOp::Mul => x.checked_mul(*y)?,
                _ => return None,
            };
            let node = self.node(Kind::Lit(v), BOOL, Interval::exact(v))?;
            return Some(Val { node, typed: false });
        }
        let (a, b, ty) = self.pair(a, b)?;
        if let Some(v) = self.move_pos(op, a, b, ty) {
            return Some(v);
        }
        let (ra, rb) = (self.range(a), self.range(b));
        // The block works this out on every step, also where an `if` around it doesn't hold. So divide by the
        // number the condition promises, never by the value itself, which may be 0 on the other steps.
        let b = if matches!(op, BinOp::Div | BinOp::Rem) && rb.lo == rb.hi {
            self.node(Kind::Lit(rb.lo), ty, rb)?
        } else {
            b
        };
        let shift = |r: Interval| (r.lo == r.hi && r.lo >= 0 && r.lo < i128::from(ty.bits)).then_some(r.lo as u32);
        let above = |hi: i128| (1i128 << (128 - (hi as u128).leading_zeros())) - 1;
        let corners = |f: fn(i128, i128) -> Option<i128>| {
            let c = [f(ra.lo, rb.lo)?, f(ra.lo, rb.hi)?, f(ra.hi, rb.lo)?, f(ra.hi, rb.hi)?];
            Some(Interval { lo: *c.iter().min()?, hi: *c.iter().max()? })
        };
        let (ir, r) = match op {
            BinOp::Add => ("add", corners(i128::checked_add)?),
            BinOp::Sub => ("sub", corners(i128::checked_sub)?),
            BinOp::Mul => ("mul", corners(i128::checked_mul)?),
            BinOp::Shl => ("shl", { let s = shift(rb)?; Interval { lo: ra.lo.checked_mul(1 << s)?, hi: ra.hi.checked_mul(1 << s)? } }),
            BinOp::Shr => (if ty.signed { "ashr" } else { "lshr" }, { let s = shift(rb)?; Interval { lo: ra.lo >> s, hi: ra.hi >> s } }),
            BinOp::BitAnd => ("and", match (ra.lo >= 0, rb.lo >= 0) {
                (true, true) => Interval { lo: 0, hi: ra.hi.min(rb.hi) },
                (true, false) => Interval { lo: 0, hi: ra.hi },
                (false, true) => Interval { lo: 0, hi: rb.hi },
                _ => ty.full_interval(),
            }),
            BinOp::BitOr | BinOp::BitXor => (if op == BinOp::BitOr { "or" } else { "xor" }, {
                if ra.lo >= 0 && rb.lo >= 0 { Interval { lo: 0, hi: above(ra.hi.max(rb.hi)) } } else { ty.full_interval() }
            }),
            BinOp::Div | BinOp::Rem if ra.lo >= 0 && rb.lo == rb.hi && rb.lo > 0 => {
                if op == BinOp::Div { ("udiv", Interval { lo: ra.lo / rb.lo, hi: ra.hi / rb.lo }) }
                else { ("urem", Interval { lo: 0, hi: ra.hi.min(rb.lo - 1) }) }
            }
            _ => return None,
        };
        // Outside the type: the careful loop has a check here that can stop the program.
        if !fits(r, ty) {
            return None;
        }
        self.typed(Kind::Op(ir, a, b), ty, r)
    }

    /// `offset + i`, `i - 1`: still the position, moved.
    fn move_pos(&mut self, op: BinOp, a: N, b: N, ty: IntTypeInfo) -> Option<Val> {
        let (p, other, minus) = match (op, &self.plan.nodes[a].kind, &self.plan.nodes[b].kind) {
            (BinOp::Add, Kind::Pos(p), _) => (p.clone(), b, false),
            (BinOp::Add, _, Kind::Pos(p)) => (p.clone(), a, false),
            (BinOp::Sub, Kind::Pos(p), _) => (p.clone(), b, true),
            _ => return None,
        };
        let mut p = p;
        match self.plan.nodes[other].kind {
            Kind::Lit(v) => {
                let v = i64::try_from(v).ok()?;
                p.add = if minus { p.add.checked_sub(v)? } else { p.add.checked_add(v)? };
            }
            Kind::Fixed(f) if !minus => {
                p.plus.push(f);
                p.plus.sort_unstable();
            }
            _ => return None,
        }
        self.pos(p, ty)
    }

    fn value(&mut self, e: &Expr) -> Option<Val> {
        self.budget = self.budget.checked_sub(1)?;
        if !matches!(e.kind, ExprKind::Literal(_)) {
            let before = self.read_outside.clone();
            if let Some((f, ty)) = self.read_fixed(e) {
                return match (&f, ty) {
                    (Fixed::Lit(v), None) => {
                        let node = self.node(Kind::Lit(*v), BOOL, Interval::exact(*v))?;
                        Some(Val { node, typed: false })
                    }
                    (_, Some(ty)) => self.fixed(f, ty),
                    _ => None,
                };
            }
            self.read_outside = before;
        }
        match &e.kind {
            ExprKind::Literal(Literal::Int { value, suffix, .. }) => {
                let v = i128::try_from(*value).ok()?;
                let ty = match suffix {
                    Some(_) => Some(self.expr_ty(e)?),
                    None => None,
                };
                if ty.is_some_and(|t| !fits(Interval::exact(v), t)) {
                    return None;
                }
                let node = self.node(Kind::Lit(v), ty.unwrap_or(BOOL), Interval::exact(v))?;
                Some(Val { node, typed: ty.is_some() })
            }
            ExprKind::Literal(Literal::Bool(b)) => {
                let v = i128::from(*b);
                self.typed(Kind::Lit(v), BOOL, Interval::exact(v))
            }
            ExprKind::Path(_) => {
                let name = one_name(e)?;
                let (node, _) = (*self.locals.get(name)?)?;
                Some(Val { node, typed: true })
            }
            ExprKind::Cast { expr, ty } => {
                let to = int_ty(&self.fe.mod_emit.tctx.from_cast_type(ty))?;
                let v = self.value(expr)?;
                if !v.typed {
                    let node = self.as_ty(v, to)?;
                    return Some(Val { node, typed: true });
                }
                let from = &self.plan.nodes[v.node];
                if from.ty == to {
                    return Some(v);
                }
                if let Kind::Pos(p) = &from.kind {
                    if to.bits < 32 {
                        return None;
                    }
                    let p = p.clone();
                    return self.pos(p, to);
                }
                let r = self.range(v.node);
                let r = if fits(r, to) { r } else { to.full_interval() };
                self.typed(Kind::Cast(v.node), to, r)
            }
            ExprKind::Unary { op: UnaryOp::Neg, expr } => {
                let v = self.value(expr)?;
                let zero = self.node(Kind::Lit(0), BOOL, Interval::exact(0))?;
                self.arith(BinOp::Sub, Val { node: zero, typed: false }, v)
            }
            ExprKind::Unary { op: UnaryOp::Not, expr } => {
                let v = self.value(expr)?;
                (v.typed && self.plan.nodes[v.node].ty == BOOL).then_some(())?;
                let one = self.node(Kind::Lit(1), BOOL, Interval::exact(1))?;
                self.typed(Kind::Op("xor", v.node, one), BOOL, BOOL.full_interval())
            }
            ExprKind::Binary { op: op @ (BinOp::AndAnd | BinOp::OrOr), lhs, rhs } => {
                let a = self.truth(lhs)?;
                let mark = self.known.len();
                self.learn(a, *op == BinOp::AndAnd);
                let b = self.truth(rhs);
                self.known.truncate(mark);
                let ir = if *op == BinOp::AndAnd { "and" } else { "or" };
                self.typed(Kind::Op(ir, a, b?), BOOL, BOOL.full_interval())
            }
            ExprKind::Binary {
                op: op @ (BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge),
                lhs,
                rhs,
            } => {
                let (a, b) = (self.value(lhs)?, self.value(rhs)?);
                let (a, b, _) = self.pair(a, b)?;
                self.typed(Kind::Cmp(*op, a, b), BOOL, BOOL.full_interval())
            }
            ExprKind::Binary { op: BinOp::Shl | BinOp::Shr, lhs, rhs } => {
                let ExprKind::Binary { op, .. } = &e.kind else { return None };
                let a = self.value(lhs)?;
                a.typed.then_some(())?;
                let ty = self.plan.nodes[a.node].ty;
                // The count may have another type than the value.
                let s = self.value(rhs)?;
                let Kind::Lit(s) = self.plan.nodes[s.node].kind else { return None };
                let s = self.node(Kind::Lit(s), ty, Interval::exact(s))?;
                self.arith(*op, a, Val { node: s, typed: true })
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let (a, b) = (self.value(lhs)?, self.value(rhs)?);
                if a.typed && self.plan.nodes[a.node].ty == BOOL {
                    return None;
                }
                self.arith(*op, a, b)
            }
            ExprKind::Index { target, indices } => {
                let [index] = indices.as_slice() else { return None };
                let (list, elem) = self.list(target)?;
                let at = self.value(index)?;
                let Kind::Pos(p) = &self.plan.nodes[at.node].kind else { return None };
                let p = p.clone();
                self.typed(Kind::Elem(list, p), elem, elem.full_interval())
            }
            ExprKind::Call { callee, args, .. } => {
                let name = one_name(callee)?;
                let [a, b] = args.as_slice() else { return None };
                if a.name.is_some() || b.name.is_some() || self.fe.mod_emit.fns.contains_key(name) {
                    return None;
                }
                if self.fe.lookup_var(name).is_some() || self.fe.closure_ast_bindings.contains_key(name) {
                    return None;
                }
                let (a, b) = (self.value(&a.value)?, self.value(&b.value)?);
                match name {
                    "min" | "max" => {
                        let (a, b, ty) = self.pair(a, b)?;
                        let (ra, rb) = (self.range(a), self.range(b));
                        let (op, r) = if name == "min" {
                            (BinOp::Lt, Interval { lo: ra.lo.min(rb.lo), hi: ra.hi.min(rb.hi) })
                        } else {
                            (BinOp::Gt, Interval { lo: ra.lo.max(rb.lo), hi: ra.hi.max(rb.hi) })
                        };
                        let c = self.node(Kind::Cmp(op, a, b), BOOL, BOOL.full_interval())?;
                        self.typed(Kind::Pick(c, a, b), ty, r)
                    }
                    "wrapping_add" | "wrapping_sub" | "wrapping_mul" => {
                        let (a, b, ty) = self.pair(a, b)?;
                        let ir = &name["wrapping_".len()..];
                        let ir = ["add", "sub", "mul"].into_iter().find(|x| *x == ir)?;
                        self.typed(Kind::Op(ir, a, b), ty, ty.full_interval())
                    }
                    _ => None,
                }
            }
            ExprKind::If { cond, then_block, else_branch: Some(other) } => {
                let c = self.truth(cond)?;
                let a = self.arm(c, true, |r| r.block_value(then_block))?;
                let b = self.arm(c, false, |r| match other {
                    ElseBranch::Block(b) => r.block_value(b),
                    ElseBranch::If(e) => r.value(e),
                })?;
                if !a.typed && !b.typed {
                    // `if c { 1 } else { 0 }` on its own: the type comes from the checker.
                    let ty = self.expr_ty(e)?;
                    let (a, b) = (self.as_ty(a, ty)?, self.as_ty(b, ty)?);
                    return self.pick(c, a, b, ty);
                }
                let (a, b, ty) = self.pair(a, b)?;
                self.pick(c, a, b, ty)
            }
            ExprKind::Block(b) => self.block_value(b),
            _ => None,
        }
    }

    fn pick(&mut self, c: N, a: N, b: N, ty: IntTypeInfo) -> Option<Val> {
        let r = self.plan.nodes[a].range.join(self.plan.nodes[b].range);
        self.typed(Kind::Pick(c, a, b), ty, r)
    }

    fn truth(&mut self, e: &Expr) -> Option<N> {
        let v = self.value(e)?;
        (v.typed && self.plan.nodes[v.node].ty == BOOL).then_some(v.node)
    }

    fn arm<T>(&mut self, c: N, holds: bool, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let mark = self.known.len();
        self.learn(c, holds);
        let r = f(self);
        self.known.truncate(mark);
        r
    }

    /// What `c` being true or false says about the values it compares.
    fn learn(&mut self, c: N, holds: bool) {
        match self.plan.nodes[c].kind.clone() {
            Kind::Op("and", a, b) if holds => {
                self.learn(a, true);
                self.learn(b, true);
            }
            Kind::Op("or", a, b) if !holds => {
                self.learn(a, false);
                self.learn(b, false);
            }
            Kind::Op("xor", a, one) if self.plan.nodes[one].kind == Kind::Lit(1) && self.plan.nodes[one].ty == BOOL => {
                self.learn(a, !holds);
            }
            Kind::Cmp(op, a, b) => {
                let op = match (op, holds) {
                    (op, true) => op,
                    (BinOp::Lt, _) => BinOp::Ge,
                    (BinOp::Le, _) => BinOp::Gt,
                    (BinOp::Gt, _) => BinOp::Le,
                    (BinOp::Ge, _) => BinOp::Lt,
                    (BinOp::Eq, _) => BinOp::Neq,
                    (_, _) => BinOp::Eq,
                };
                let (ra, rb) = (self.range(a), self.range(b));
                let (full_lo, full_hi) = (i128::MIN / 2, i128::MAX / 2);
                let (ka, kb) = match op {
                    BinOp::Lt => (Interval { lo: full_lo, hi: rb.hi - 1 }, Interval { lo: ra.lo + 1, hi: full_hi }),
                    BinOp::Le => (Interval { lo: full_lo, hi: rb.hi }, Interval { lo: ra.lo, hi: full_hi }),
                    BinOp::Gt => (Interval { lo: rb.lo + 1, hi: full_hi }, Interval { lo: full_lo, hi: ra.hi - 1 }),
                    BinOp::Ge => (Interval { lo: rb.lo, hi: full_hi }, Interval { lo: full_lo, hi: ra.hi }),
                    BinOp::Eq => (rb, ra),
                    _ => return,
                };
                self.known.push((a, ka));
                self.known.push((b, kb));
            }
            _ => {}
        }
    }

    fn block_value(&mut self, b: &Block) -> Option<Val> {
        let saved = self.locals.clone();
        let mut v = None;
        if b.stmts.iter().all(|s| matches!(s, Stmt::Tail(t @ TailStmt::Let { .. }) if self.step(t, None).is_some())) {
            if let Some(TailStmt::Expr(e)) = b.tail.as_deref() {
                v = self.value(e);
            }
        }
        self.locals = saved;
        v
    }

    /// The statements of a block that run when `when` holds.
    fn block(&mut self, b: &Block, when: Option<N>, skip_last: bool) -> Option<()> {
        let outer = self.locals.clone();
        let all: Vec<&TailStmt> = b
            .stmts
            .iter()
            .map(|s| match s {
                Stmt::Tail(t) => Some(t),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .chain(b.tail.as_deref())
            .collect();
        let shadowed = all.iter().any(|t| {
            matches!(t, TailStmt::Let { pattern, .. }
                if matches!(&pattern.kind, PatternKind::Path(p) if outer.contains_key(&p.segments[0])))
        });
        // A name used twice would need a scope of its own here.
        if shadowed {
            return None;
        }
        let n = all.len() - usize::from(skip_last);
        for t in &all[..n] {
            self.step(t, when)?;
        }
        self.locals.retain(|name, _| outer.contains_key(name));
        Some(())
    }

    fn step(&mut self, t: &TailStmt, when: Option<N>) -> Option<()> {
        self.budget = self.budget.checked_sub(1)?;
        match t {
            TailStmt::Let { id, attrs, pattern, ty, init, .. } => {
                attrs.is_empty().then_some(())?;
                let PatternKind::Path(p) = &pattern.kind else { return None };
                let [name] = p.segments.as_slice() else { return None };
                // Hiding the loop variable or a sum would confuse the rest of the reading.
                if self.var.as_deref() == Some(name) || self.plan.sums.iter().any(|s| s.name == *name) {
                    return None;
                }
                let want = match ty {
                    Some(t) => Some(self.fe.mod_emit.tctx.from_type_expr_subst(t, &self.fe.type_subst)),
                    None => self.fe.resolve_hir_node_ty(*id),
                };
                let v = self.value(init)?;
                let node = if v.typed {
                    v.node
                } else {
                    self.as_ty(v, int_ty(want.as_ref()?)?)?
                };
                let ty = self.plan.nodes[node].ty;
                if let Some(ValType::Int(_) | ValType::UInt(_) | ValType::Bool) = &want {
                    let want = if want == Some(ValType::Bool) { BOOL } else { int_ty(want.as_ref()?)? };
                    (want == ty).then_some(())?;
                }
                self.locals.insert(name.clone(), Some((node, ty)));
                Some(())
            }
            TailStmt::Assign { lhs, op, rhs, .. } => {
                let name = one_name(lhs)?;
                if let Some(old) = self.locals.get(name).copied() {
                    let (old, ty) = old?;
                    let old_v = Val { node: old, typed: true };
                    let r = self.value(rhs)?;
                    let new = match op {
                        AssignOp::Assign => self.as_ty(r, ty)?,
                        AssignOp::AddAssign => self.arith(BinOp::Add, old_v, r)?.node,
                        AssignOp::SubAssign => self.arith(BinOp::Sub, old_v, r)?.node,
                        AssignOp::MulAssign => self.arith(BinOp::Mul, old_v, r)?.node,
                        AssignOp::DivAssign => return None,
                    };
                    let node = match when {
                        Some(c) => self.pick(c, new, old, ty)?.node,
                        None => new,
                    };
                    self.locals.insert(name.to_string(), Some((node, ty)));
                    return Some(());
                }
                self.add_to_sum(name, *op, rhs, when)
            }
            TailStmt::Expr(e) => {
                let ExprKind::If { cond, then_block, else_branch } = &e.kind else { return None };
                let c = self.truth(cond)?;
                let and = |r: &mut Self, c: N| match when {
                    Some(w) => r.node(Kind::Op("and", w, c), BOOL, BOOL.full_interval()),
                    None => Some(c),
                };
                let on = and(self, c)?;
                self.arm(c, true, |r| r.block(then_block, Some(on), false))?;
                if let Some(other) = else_branch {
                    let one = self.node(Kind::Lit(1), BOOL, Interval::exact(1))?;
                    let not = self.node(Kind::Op("xor", c, one), BOOL, BOOL.full_interval())?;
                    let off = and(self, not)?;
                    self.arm(c, false, |r| match other {
                        ElseBranch::Block(b) => r.block(b, Some(off), false),
                        ElseBranch::If(e) => r.step(&TailStmt::Expr((**e).clone()), Some(off)),
                    })?;
                }
                Some(())
            }
            _ => None,
        }
    }

    /// `s = s + a`, `s = s + a - b`, `s = a + s`, `s += a` and `s -= a`.
    fn add_to_sum(&mut self, name: &str, op: AssignOp, rhs: &Expr, when: Option<N>) -> Option<()> {
        if self.var.as_deref() == Some(name) {
            return None;
        }
        let ty = int_ty(&self.fe.lookup_var(name)?.ty).filter(|t| t.bits >= 32)?;
        let mut parts: Vec<(&Expr, bool)> = Vec::new();
        match op {
            AssignOp::AddAssign => parts.push((rhs, false)),
            AssignOp::SubAssign => parts.push((rhs, true)),
            AssignOp::Assign => {
                let mut at = rhs;
                loop {
                    let ExprKind::Binary { op: o @ (BinOp::Add | BinOp::Sub), lhs, rhs } = &at.kind else { return None };
                    if one_name(lhs) == Some(name) {
                        parts.push((rhs, *o == BinOp::Sub));
                        break;
                    }
                    if *o == BinOp::Add && one_name(rhs) == Some(name) {
                        parts.push((lhs, false));
                        break;
                    }
                    parts.push((rhs, *o == BinOp::Sub));
                    at = lhs;
                }
            }
            _ => return None,
        }
        for (e, minus) in parts {
            if minus && !ty.signed {
                return None;
            }
            let v = self.value(e)?;
            let mut n = self.as_ty(v, ty)?;
            let mut r = self.range(n);
            if let Some(c) = when {
                let zero = self.node(Kind::Lit(0), ty, Interval::exact(0))?;
                r = r.join(Interval::exact(0));
                n = self.node(Kind::Pick(c, n, zero), ty, r)?;
            }
            let (lo, hi) = if minus { (-r.hi, -r.lo) } else { (r.lo, r.hi) };
            let at = match self.plan.sums.iter().position(|s| s.name == name) {
                Some(at) => at,
                None => {
                    self.plan.sums.push(Sum { name: name.to_string(), ty, parts: vec![], minus: vec![], lo: 0, hi: 0 });
                    self.plan.sums.len() - 1
                }
            };
            let s = &mut self.plan.sums[at];
            s.parts.push(n);
            s.minus.push(minus);
            s.lo += lo.min(0);
            s.hi += hi.max(0);
        }
        Some(())
    }

    /// Picks the narrowest type for each sum and the length of a block.
    fn choose_stages(&mut self) {
        // Totals narrower than what is read would only add steps to pack them.
        let read = self.plan.nodes.iter().filter(|n| matches!(n.kind, Kind::Elem(..))).map(|n| n.ty.bits).max();
        let read = read.unwrap_or(32);
        let mut one = Stage { group: 1, lanes: vec![], block: MAX_BLOCK, least: MIN_STEPS };
        for s in &self.plan.sums {
            let lane = [(8u16, 192), (16, 128), (32, 1024), (64, 1024)].into_iter().find_map(|(bits, least)| {
                if bits < read || bits > s.ty.bits {
                    return None;
                }
                let steps = s.steps_in(bits);
                (steps >= least).then_some((bits, steps))
            });
            let (lane, steps) = match lane {
                Some((bits, steps)) => (Lane { bits, gather: false }, steps),
                None => (Lane { bits: s.ty.bits, gather: true }, GATHER_BLOCK),
            };
            one.lanes.push(lane);
            one.block = one.block.min(steps);
        }
        one.block &= !63;
        // Worth it for a longer block, or for narrower totals, which fit more of them in a register.
        let longer = |many: &Stage| one.block < LONG_BLOCK && many.block > one.block;
        let narrower = |many: &Stage| many.lanes.iter().zip(&one.lanes).any(|(m, o)| m.bits < o.bits);
        let many = self.lane_totals(read).filter(|many| longer(many) || narrower(many));
        self.plan.stages = many.into_iter().chain([one]).collect();
    }

    /// Blocks where every lane of a vector has its own total. `None` when a sum has no narrower type to
    /// use, or when the loop needs the position as a number, which would fill many registers.
    fn lane_totals(&self, read: u16) -> Option<Stage> {
        let plan = &self.plan;
        if plan.sums.iter().flat_map(|s| &s.parts).any(|n| plan.uses_pos(*n)) {
            return None;
        }
        let group = GROUP_BYTES * 8 / usize::from(read);
        let mut groups = i128::MAX;
        let mut lanes = Vec::new();
        for s in &plan.sums {
            let (bits, fit) = [8u16, 16, 32]
                .into_iter()
                .filter(|bits| *bits >= read && *bits < s.ty.bits)
                .map(|bits| (bits, s.steps_in(bits)))
                .find(|(_, fit)| *fit >= MIN_GROUPS)?;
            // All lanes together also have to stay inside the room that is checked before a block.
            groups = groups.min(fit).min(s.room() / (s.most() * group as i128));
            lanes.push(Lane { bits, gather: false });
        }
        (groups >= MIN_GROUPS).then_some(Stage { group, lanes, block: groups * group as i128, least: 2 * group as i64 })
    }
}

impl<'a> FnEmitter<'a> {
    pub(super) fn plan_sum_loop(&mut self, shape: SumLoop, body: &Block) -> Option<SumPlan> {
        let m = &self.mod_emit;
        if m.sanitize || m.is_nvptx() || !matches!(m.opt_level, 2 | 3) || self.in_contract {
            return None;
        }
        // Cheap way out for most loops: something has to be added to a name.
        if body.stmts.is_empty() && body.tail.is_none() {
            return None;
        }
        let usize_ty = int_ty(&self.usize_ty())?;
        let nothing = Pos { plus: vec![], add: 0 };
        let mut r = Reader {
            fe: self,
            plan: SumPlan {
                start: Fixed::Lit(0),
                end: Fixed::Lit(0),
                loop_ty: usize_ty,
                outer_var: None,
                fixed: vec![],
                lists: vec![],
                spots: vec![],
                nodes: vec![],
                sums: vec![],
                stages: vec![],
            },
            locals: HashMap::new(),
            var: None,
            read_outside: HashSet::new(),
            known: vec![],
            budget: 400,
        };
        let mut skip_last = false;
        match shape {
            SumLoop::Range { var, start, end, ty } => {
                let ty = int_ty(&ty)?;
                r.plan.loop_ty = ty;
                let (s, st) = r.read_fixed(start)?;
                let (e, et) = r.read_fixed(end)?;
                if st.is_some_and(|t| t != ty) || et.is_some_and(|t| t != ty) {
                    return None;
                }
                if let (Fixed::Lit(a), Fixed::Lit(b)) = (&s, &e) {
                    if b - a < i128::from(MIN_STEPS) {
                        return None;
                    }
                }
                (r.plan.start, r.plan.end) = (s, e);
                let node = r.pos(nothing, ty)?.node;
                r.locals.insert(var.to_string(), Some((node, ty)));
            }
            SumLoop::Each { var, pair, data, len, elem } => {
                let ty = int_ty(elem)?;
                r.plan.lists.push((List::View(data.to_string(), len.to_string()), elem.clone()));
                r.plan.loop_ty = IntTypeInfo { signed: false, bits: 64 };
                let node = r.typed(Kind::Elem(0, nothing.clone()), ty, ty.full_interval())?.node;
                r.locals.insert(var.to_string(), Some((node, ty)));
                if let Some(pair) = pair {
                    let ty = IntTypeInfo { signed: true, bits: 64 };
                    let node = r.pos(nothing, ty)?.node;
                    r.locals.insert(pair.to_string(), Some((node, ty)));
                }
            }
            SumLoop::While { cond } => {
                let ExprKind::Binary { op: BinOp::Lt, lhs, rhs } = &cond.kind else { return None };
                let name = one_name(lhs)?;
                let ty = int_ty(&r.fe.lookup_var(name)?.ty)?;
                // Changing it anywhere else than in the last line is not a counted loop, and a limit made
                // from it, like `while i < n - i`, moves on every step.
                r.var = Some(name.to_string());
                let (e, et) = r.read_fixed(rhs)?;
                if et.is_some_and(|t| t != ty) {
                    return None;
                }
                let last = match (&body.tail, body.stmts.last()) {
                    (Some(t), _) => &**t,
                    (None, Some(Stmt::Tail(t))) => t,
                    _ => return None,
                };
                let TailStmt::Assign { lhs: to, op, rhs: by, .. } = last else { return None };
                let is_one = |e: &Expr| matches!(&e.kind, ExprKind::Literal(Literal::Int { value: 1, .. }));
                let steps_by_one = one_name(to) == Some(name)
                    && match (op, &by.kind) {
                        (AssignOp::AddAssign, _) => is_one(by),
                        (AssignOp::Assign, ExprKind::Binary { op: BinOp::Add, lhs, rhs }) => {
                            one_name(lhs) == Some(name) && is_one(rhs)
                        }
                        _ => false,
                    };
                steps_by_one.then_some(())?;
                skip_last = true;
                r.plan.start = Fixed::Expr((**lhs).clone(), ty);
                r.plan.end = e;
                r.plan.loop_ty = ty;
                r.plan.outer_var = Some(name.to_string());
                let node = r.pos(nothing, ty)?.node;
                r.locals.insert(name.to_string(), Some((node, ty)));
            }
        }
        // The loop variable is read like a local, but a write to it ends the reading.
        let loop_names: Vec<String> = r.locals.keys().cloned().collect();
        if assigns_any(body, &loop_names, skip_last) {
            return None;
        }
        r.block(body, None, skip_last)?;
        if r.plan.sums.is_empty() || r.plan.sums.iter().any(|s| r.read_outside.contains(&s.name)) {
            return None;
        }
        // Without a list to read, LLVM often finds a formula for the whole loop.
        if !r.plan.nodes.iter().any(|n| matches!(n.kind, Kind::Elem(..))) {
            return None;
        }
        r.choose_stages();
        Some(r.plan)
    }

    /// A fixed value in 64 bits. Clears `ok` when the careful loop has to work it out.
    fn sum_fixed(&mut self, f: &Fixed, ok: &mut Vec<String>) -> Result<String, CodegenError> {
        Ok(match f {
            Fixed::Lit(v) => v.to_string(),
            Fixed::Expr(e, ty) => {
                let v = self.emit_expr(e, None)?.ok_or_else(|| CodegenError::Internal("loop bound without a value".into()))?;
                if ty.bits == 64 {
                    if !ty.signed {
                        let c = self.next_reg("sb_small");
                        self.emit_line(format!("{c} = icmp sge i64 {}, 0", v.reg));
                        ok.push(c);
                    }
                    v.reg
                } else {
                    let r = self.next_reg("sb_wide");
                    let ext = if ty.signed { "sext" } else { "zext" };
                    self.emit_line(format!("{r} = {ext} i{} {} to i64", ty.bits, v.reg));
                    r
                }
            }
            Fixed::Op(op, a, b, ty) => {
                let (a, b) = (self.sum_fixed(a, ok)?, self.sum_fixed(b, ok)?);
                let r = self.sum_checked(match op { BinOp::Add => "add", BinOp::Sub => "sub", _ => "mul" }, &a, &b, ok);
                self.sum_in_type(&r, *ty, ok);
                r
            }
        })
    }

    fn sum_checked(&mut self, op: &str, a: &str, b: &str, ok: &mut Vec<String>) -> String {
        let intr = self.mod_emit.declare_int_op_overflow(op, 64, true);
        let (pair, r, bad, good) = (self.next_reg("sb_p"), self.next_reg("sb_v"), self.next_reg("sb_o"), self.next_reg("sb_ok"));
        self.emit_line(format!("{pair} = call {{ i64, i1 }} @{intr}(i64 {a}, i64 {b})"));
        self.emit_line(format!("{r} = extractvalue {{ i64, i1 }} {pair}, 0"));
        self.emit_line(format!("{bad} = extractvalue {{ i64, i1 }} {pair}, 1"));
        self.emit_line(format!("{good} = xor i1 {bad}, true"));
        ok.push(good);
        r
    }

    fn sum_in_type(&mut self, r: &str, ty: IntTypeInfo, ok: &mut Vec<String>) {
        let mut need = |fe: &mut Self, pred: &str, lim: i128| {
            let c = fe.next_reg("sb_in");
            fe.emit_line(format!("{c} = icmp {pred} i64 {r}, {lim}"));
            ok.push(c);
        };
        if !ty.signed || ty.bits < 64 {
            need(self, "sge", ty.min_val());
        }
        if ty.bits < 64 {
            need(self, "sle", ty.max_val());
        }
    }

    /// Emits the fast blocks and leaves off at the start of the careful loop. Gives the position to go on
    /// from, in the type of the loop variable.
    pub(super) fn emit_sum_blocks(&mut self, plan: &SumPlan, line: u32) -> Result<String, CodegenError> {
        let i64_ty = ValType::Int(64);
        let mut ok = Vec::new();
        let start = self.sum_fixed(&plan.start, &mut ok)?;
        let each_len = match &plan.lists.first() {
            Some((List::View(_, len), _)) => Some(len.clone()),
            _ => None,
        };
        // Both ends are plain numbers: long enough, or there would be no plan.
        let known = each_len.is_none() && matches!((&plan.start, &plan.end), (Fixed::Lit(_), Fixed::Lit(_)));
        let end = match each_len {
            Some(len) => len,
            None => self.sum_fixed(&plan.end, &mut ok)?,
        };
        let at_slot = self.alloc_stack(&i64_ty, "sb_at");
        self.emit_line(format!("store i64 {start}, ptr {at_slot}"));
        let careful = self.next_bb("sum_careful");
        if !known {
            // A short loop goes straight to the careful one, before anything else is worked out for blocks.
            // If this wraps around, the checks below still say no.
            let ready = self.next_bb("sum_ready");
            let (all, long, rare) = (self.next_reg("sb_steps"), self.next_reg("sb_long"), self.next_reg("sb_rare"));
            self.emit_line(format!("{all} = sub i64 {end}, {start}"));
            self.emit_line(format!("{long} = icmp sge i64 {all}, {MIN_STEPS}"));
            // Not that long loops are rare, but only a short one notices where its code sits.
            self.mod_emit.declare_extern_raw("llvm.expect.i1", "declare i1 @llvm.expect.i1(i1, i1)".into());
            self.emit_line(format!("{rare} = call i1 @llvm.expect.i1(i1 {long}, i1 false)"));
            self.emit_line(format!("br i1 {rare}, label %{ready}, label %{careful}"));
            self.start_bb(&ready);
        }
        if plan.loop_ty.signed {
            self.sum_in_type(&start, IntTypeInfo { signed: false, bits: 64 }, &mut ok);
            self.sum_in_type(&end, IntTypeInfo { signed: false, bits: 64 }, &mut ok);
        }
        let mut fixed = Vec::new();
        for (f, _) in &plan.fixed {
            fixed.push(self.sum_fixed(f, &mut ok)?);
        }
        let last = self.next_reg("sb_last");
        self.emit_line(format!("{last} = sub i64 {end}, 1"));
        let mut lists = Vec::new();
        for (l, ty) in &plan.lists {
            lists.push(match l {
                List::View(data, len) => (data.clone(), len.clone()),
                List::Place(p) => self.sum_list(p, ty, line)?,
            });
        }
        // Every position has to fit its type, and its list, at the first step and at the last.
        for (p, ty) in &plan.spots {
            let far = self.sum_spot(p, &last, &fixed, &mut ok);
            self.sum_in_type(&far, IntTypeInfo { signed: true, ..*ty }, &mut ok);
        }
        let mut seen: Vec<(usize, &Pos)> = Vec::new();
        for n in &plan.nodes {
            let Kind::Elem(list, p) = &n.kind else { continue };
            if seen.contains(&(*list, p)) || matches!(plan.lists[*list].0, List::View(..)) {
                continue;
            }
            seen.push((*list, p));
            let near = self.sum_spot(p, &start, &fixed, &mut ok);
            self.sum_in_type(&near, IntTypeInfo { signed: false, bits: 64 }, &mut ok);
            let far = self.sum_spot(p, &last, &fixed, &mut ok);
            let c = self.next_reg("sb_inside");
            self.emit_line(format!("{c} = icmp slt i64 {far}, {}", lists[*list].1));
            ok.push(c);
        }
        for (p, _) in plan.spots.iter().filter(|(p, _)| p.add < 0) {
            let near = self.sum_spot(p, &start, &fixed, &mut ok);
            self.sum_in_type(&near, IntTypeInfo { signed: false, bits: 64 }, &mut ok);
        }
        for f in plan.spots.iter().flat_map(|(p, _)| &p.plus) {
            self.sum_in_type(&fixed[*f].clone(), IntTypeInfo { signed: false, bits: 64 }, &mut ok);
        }

        let run = self.next_bb("sum_run");
        let all = self.sum_all(&ok);
        self.emit_line(format!("br i1 {all}, label %{run}, label %{careful}"));
        self.start_bb(&run);
        let mut sums = Vec::new();
        for s in &plan.sums {
            let var = self.lookup_var(&s.name).ok_or_else(|| CodegenError::Internal("sum without a place".into()))?;
            sums.push(var.ptr_reg.clone());
        }
        let around = Around { at_slot: &at_slot, end: &end, fixed: &fixed, lists: &lists, sums: &sums, careful: &careful };
        if known {
            self.emit_sum_stages(plan, &around);
        } else {
            self.emit_sum_call(plan, &around);
        }

        self.start_bb(&careful);
        let at = self.next_reg("sb_resume");
        self.emit_line(format!("{at} = load i64, ptr {at_slot}"));
        let w = plan.loop_ty.bits;
        let at = if w < 64 {
            let r = self.next_reg("sb_resume");
            self.emit_line(format!("{r} = trunc i64 {at} to i{w}"));
            r
        } else {
            at
        };
        if let Some(name) = &plan.outer_var {
            let slot = self.lookup_var(name).ok_or_else(|| CodegenError::Internal("loop variable without a place".into()))?.ptr_reg.clone();
            self.emit_line(format!("store i{w} {at}, ptr {slot}"));
        }
        Ok(at)
    }

    fn emit_sum_stages(&mut self, plan: &SumPlan, around: &Around) {
        let mut heads: Vec<String> = plan.stages.iter().map(|_| self.next_bb("sum_head")).collect();
        self.emit_line(format!("br label %{}", heads[0]));
        heads.push(around.careful.to_string());
        for (stage, to) in plan.stages.iter().zip(heads.windows(2)) {
            self.emit_sum_stage(plan, stage, around, &to[0], &to[1]);
        }
    }

    /// Runs the blocks in a function of their own, so the registers they need cost a short loop nothing.
    fn emit_sum_call(&mut self, plan: &SumPlan, around: &Around) {
        let name = format!("__phase_sums_{}", self.mod_emit.fn_defs.len());
        // Everything goes in by value: the position, the end, what stays the same, the lists, the sums.
        let (mut takes, mut gives) = (Vec::new(), Vec::new());
        let mut pass = |fe: &mut Self, ty: &str, v: &str| {
            let inside = fe.next_reg("sb_in");
            takes.push(format!("{ty} {inside}"));
            gives.push(format!("{ty} {v}"));
            inside
        };
        let start = self.next_reg("sb_from");
        self.emit_line(format!("{start} = load i64, ptr {}", around.at_slot));
        let from = pass(self, "i64", &start);
        let end = pass(self, "i64", around.end);
        let fixed: Vec<String> = around.fixed.iter().map(|f| pass(self, "i64", f)).collect();
        let lists: Vec<_> = around.lists.iter().map(|(data, len)| (pass(self, "ptr", data), len.clone())).collect();
        let mut held = Vec::new();
        for (s, slot) in plan.sums.iter().zip(around.sums) {
            let v = self.next_reg("sb_held");
            self.emit_line(format!("{v} = load i{}, ptr {slot}", s.ty.bits));
            held.push(pass(self, &format!("i{}", s.ty.bits), &v));
        }

        let outside = std::mem::take(&mut self.body_lines);
        let (from_bb, over) = (self.cur_bb.clone(), self.next_bb("sum_over"));
        let types: Vec<String> = std::iter::once("i64".to_string()).chain(plan.sums.iter().map(|s| format!("i{}", s.ty.bits))).collect();
        let slots: Vec<String> = types.iter().map(|_| self.next_reg("sb_slot")).collect();
        for ((slot, ty), v) in slots.iter().zip(&types).zip(std::iter::once(&from).chain(&held)) {
            self.emit_line(format!("{slot} = alloca {ty}"));
            self.emit_line(format!("store {ty} {v}, ptr {slot}"));
        }
        self.emit_sum_stages(plan, &Around { at_slot: &slots[0], end: &end, fixed: &fixed, lists: &lists, sums: &slots[1..], careful: &over });
        self.start_bb(&over);
        let whole = format!("{{ {} }}", types.join(", "));
        let mut all = "poison".to_string();
        for (i, (slot, ty)) in slots.iter().zip(&types).enumerate() {
            let (v, r) = (self.next_reg("sb_out"), self.next_reg("sb_all"));
            self.emit_line(format!("{v} = load {ty}, ptr {slot}"));
            self.emit_line(format!("{r} = insertvalue {whole} {all}, {ty} {v}, {i}"));
            all = r;
        }
        self.emit_line(format!("ret {whole} {all}"));
        let inside = std::mem::replace(&mut self.body_lines, outside);
        self.mod_emit.fn_defs.push(format!(
            "define internal {whole} @{name}({}) noinline #0 {{\nentry:\n{}\n}}\n",
            takes.join(", "),
            inside.join("\n")
        ));

        self.cur_bb = from_bb;
        let done = self.next_reg("sb_done");
        self.emit_line(format!("{done} = call {whole} @{name}({})", gives.join(", ")));
        for (i, (slot, ty)) in std::iter::once(around.at_slot).chain(around.sums.iter().map(String::as_str)).zip(&types).enumerate() {
            let v = self.next_reg("sb_got");
            self.emit_line(format!("{v} = extractvalue {whole} {done}, {i}"));
            self.emit_line(format!("store {ty} {v}, ptr {slot}"));
        }
        self.emit_line(format!("br label %{}", around.careful));
    }

    /// The blocks of one stage. Goes to `after` when too few steps are left for another one.
    fn emit_sum_stage(
        &mut self,
        plan: &SumPlan,
        stage: &Stage,
        around: &Around,
        head: &str,
        after: &str,
    ) {
        let Around { at_slot, end, fixed, lists, sums, careful } = *around;
        let group = stage.group;
        let (room, pre, body, done, keep) = (
            self.next_bb("sum_room"),
            self.next_bb("sum_pre"),
            self.next_bb(if group == 1 { "sum_fast" } else { "sum_lanes" }),
            self.next_bb("sum_done"),
            self.next_bb("sum_keep"),
        );
        // Enough left for a block?
        self.start_bb(head);
        let (at, left, enough) = (self.next_reg("sb_at"), self.next_reg("sb_left"), self.next_reg("sb_enough"));
        self.emit_line(format!("{at} = load i64, ptr {at_slot}"));
        // Both ends are 0 or more here, so this can't wrap around.
        self.emit_line(format!("{left} = sub i64 {end}, {at}"));
        self.emit_line(format!("{enough} = icmp sge i64 {left}, {}", stage.least));
        self.emit_line(format!("br i1 {enough}, label %{room}, label %{after}"));

        // Enough room in every sum?
        self.start_bb(&room);
        let (short, steps) = (self.next_reg("sb_short"), self.next_reg("sb_steps"));
        let whole = if group == 1 {
            left
        } else {
            let r = self.next_reg("sb_whole");
            self.emit_line(format!("{r} = and i64 {left}, {}", -(group as i64)));
            r
        };
        self.emit_line(format!("{short} = icmp slt i64 {whole}, {}", stage.block));
        self.emit_line(format!("{steps} = select i1 {short}, i64 {whole}, i64 {}", stage.block));
        let mut ok = Vec::new();
        let mut held = Vec::new();
        for (s, slot) in plan.sums.iter().zip(sums) {
            let (v, w) = (self.next_reg("sb_sum"), s.ty.bits);
            self.emit_line(format!("{v} = load i{w}, ptr {slot}"));
            let c = self.next_reg("sb_room");
            if s.ty.signed {
                let mid = self.next_reg("sb_mid");
                self.emit_line(format!("{mid} = add i{w} {v}, {}", 1i128 << (w - 2)));
                self.emit_line(format!("{c} = icmp ult i{w} {mid}, {}", 1u128 << (w - 1)));
            } else {
                self.emit_line(format!("{c} = icmp ult i{w} {v}, {}", 1u128 << (w - 1)));
            }
            ok.push(c);
            held.push((slot, v));
        }
        let all = self.sum_all(&ok);
        self.emit_line(format!("br i1 {all}, label %{pre}, label %{careful}"));

        self.start_bb(&pre);
        let mut spots: Vec<(Option<usize>, &Pos, String)> = Vec::new();
        for n in &plan.nodes {
            let (list, p) = match &n.kind {
                Kind::Elem(list, p) => (Some(*list), p),
                Kind::Pos(p) => (None, p),
                _ => continue,
            };
            if spots.iter().any(|(l, q, _)| *l == list && *q == p) {
                continue;
            }
            let mut r = at.clone();
            for add in p.plus.iter().map(|f| fixed[*f].clone()).chain((p.add != 0).then(|| p.add.to_string())) {
                let sum = self.next_reg("sb_base");
                self.emit_line(format!("{sum} = add i64 {r}, {add}"));
                r = sum;
            }
            if let Some(l) = list {
                let from = self.next_reg("sb_from");
                self.emit_line(format!("{from} = getelementptr inbounds i{}, ptr {}, i64 {r}", n.ty.bits, lists[l].0));
                r = from;
            }
            spots.push((list, p, r));
        }
        self.emit_line(format!("br label %{body}"));

        self.start_bb(&body);
        let (k, k_next) = (self.next_reg("sb_k"), self.next_reg("sb_k_next"));
        self.emit_line(format!("{k} = phi i64 [ 0, %{pre} ], [ {k_next}, %{body} ]"));
        let mut totals = Vec::new();
        for lane in &stage.lanes {
            let (t, t2) = (self.next_reg("sb_t"), self.next_reg("sb_t_next"));
            self.emit_line(format!("{t} = phi {} [ {}, %{pre} ], [ {t2}, %{body} ]", group_ty(group, lane.bits), group_lit(group, lane.bits, "0")));
            let gather = lane.gather.then(|| (self.next_reg("sb_bits"), self.next_reg("sb_bits_next")));
            if let Some((g, g2)) = &gather {
                self.emit_line(format!("{g} = phi i{} [ 0, %{pre} ], [ {g2}, %{body} ]", lane.bits));
            }
            totals.push((t, t2, gather));
        }
        let mut made: Vec<Option<String>> = vec![None; plan.nodes.len()];
        for ((s, lane), (t, t2, gather)) in plan.sums.iter().zip(&stage.lanes).zip(&totals) {
            let mut total = t.clone();
            let mut bits = gather.as_ref().map(|(g, _)| g.clone());
            for (i, (n, minus)) in s.parts.iter().zip(&s.minus).enumerate() {
                let v = self.sum_node(plan, *n, group, fixed, &spots, &k, &mut made);
                let w = s.ty.bits;
                if let Some(have) = &bits {
                    let mut size = v.clone();
                    if s.ty.signed {
                        // From -lim up to lim becomes 0 up to 2 * lim. Anything else sets a higher bit.
                        size = self.next_reg("sb_size");
                        self.emit_line(format!("{size} = add i{w} {v}, {}", s.trusted()));
                    }
                    let last = i + 1 == s.parts.len();
                    let next = if last { gather.as_ref().map(|(_, g2)| g2.clone()).unwrap_or_default() } else { self.next_reg("sb_or") };
                    self.emit_line(format!("{next} = or i{w} {have}, {size}"));
                    bits = Some(next);
                }
                let small = if lane.bits < w {
                    let r = self.next_reg("sb_small");
                    self.emit_line(format!("{r} = trunc {} {v} to {}", group_ty(group, w), group_ty(group, lane.bits)));
                    r
                } else {
                    v
                };
                let next = if i + 1 == s.parts.len() { t2.clone() } else { self.next_reg("sb_tot") };
                self.emit_line(format!("{next} = {} {} {total}, {small}", if *minus { "sub" } else { "add" }, group_ty(group, lane.bits)));
                total = next;
            }
        }
        self.emit_line(format!("{k_next} = add nuw nsw i64 {k}, {group}"));
        let over = self.next_reg("sb_over");
        self.emit_line(format!("{over} = icmp eq i64 {k_next}, {steps}"));
        self.emit_line(format!("br i1 {over}, label %{done}, label %{body}"));

        // Was anything too big to trust the total?
        self.start_bb(&done);
        let mut ok = Vec::new();
        for ((s, lane), (_, _, gather)) in plan.sums.iter().zip(&stage.lanes).zip(&totals) {
            if let Some((_, g2)) = gather {
                let lim = s.trusted() << u32::from(s.ty.signed);
                let c = self.next_reg("sb_trust");
                self.emit_line(format!("{c} = icmp ult i{} {g2}, {lim}", lane.bits));
                ok.push(c);
            }
        }
        let all = self.sum_all(&ok);
        self.emit_line(format!("br i1 {all}, label %{keep}, label %{careful}"));

        self.start_bb(&keep);
        for (((s, lane), (_, t2, _)), (slot, v)) in plan.sums.iter().zip(&stage.lanes).zip(&totals).zip(&held) {
            let w = s.ty.bits;
            let t = if group > 1 {
                self.sum_lanes(t2, group, lane.bits, w, s.lo < 0)
            } else if lane.bits < w {
                let r = self.next_reg("sb_ext");
                let ext = if s.lo < 0 { "sext" } else { "zext" };
                self.emit_line(format!("{r} = {ext} i{} {t2} to i{w}", lane.bits));
                r
            } else {
                t2.clone()
            };
            let r = self.next_reg("sb_new");
            self.emit_line(format!("{r} = add i{w} {v}, {t}"));
            self.emit_line(format!("store i{w} {r}, ptr {slot}"));
        }
        let next = self.next_reg("sb_next");
        self.emit_line(format!("{next} = add i64 {at}, {steps}"));
        self.emit_line(format!("store i64 {next}, ptr {at_slot}"));
        self.emit_line(format!("br label %{head}"));
    }

    /// Adds the lanes up, one register of 16 bytes at a time. Twice the bits hold any register's total,
    /// however full its lanes are: 16 lanes of 255 are 4,080. ARM does each in one instruction.
    fn sum_lanes(&mut self, lanes: &str, group: usize, bits: u16, w: u16, below_zero: bool) -> String {
        let ext = if below_zero { "sext" } else { "zext" };
        let (one, twice) = (128 / usize::from(bits), bits * 2);
        let name = format!("llvm.vector.reduce.add.v{one}i{twice}");
        self.mod_emit.declare_extern_raw(&name, format!("declare i{twice} @{name}(<{one} x i{twice}>)"));
        let mut all = String::new();
        for from in (0..group).step_by(one) {
            let (part, wide, sum) = (self.next_reg("sb_part"), self.next_reg("sb_ext"), self.next_reg("sb_reg"));
            let at: Vec<String> = (from..from + one).map(|i| format!("i32 {i}")).collect();
            let ty = group_ty(group, bits);
            self.emit_line(format!("{part} = shufflevector {ty} {lanes}, {ty} poison, <{one} x i32> <{}>", at.join(", ")));
            self.emit_line(format!("{wide} = {ext} <{one} x i{bits}> {part} to <{one} x i{twice}>"));
            self.emit_line(format!("{sum} = call i{twice} @{name}(<{one} x i{twice}> {wide})"));
            let sum = if twice < w {
                let r = self.next_reg("sb_ext");
                self.emit_line(format!("{r} = {ext} i{twice} {sum} to i{w}"));
                r
            } else {
                sum
            };
            all = if all.is_empty() {
                sum
            } else {
                let r = self.next_reg("sb_all");
                self.emit_line(format!("{r} = add i{w} {all}, {sum}"));
                r
            };
        }
        all
    }

    fn sum_all(&mut self, ok: &[String]) -> String {
        let mut all = "true".to_string();
        for c in ok {
            if all == "true" {
                all = c.clone();
                continue;
            }
            let r = self.next_reg("sb_and");
            self.emit_line(format!("{r} = and i1 {all}, {c}"));
            all = r;
        }
        all
    }

    fn sum_spot(&mut self, p: &Pos, at: &str, fixed: &[String], ok: &mut Vec<String>) -> String {
        let mut r = at.to_string();
        for f in &p.plus {
            r = self.sum_checked("add", &r, &fixed[*f], ok);
        }
        if p.add != 0 {
            r = self.sum_checked("add", &r, &p.add.to_string(), ok);
        }
        r
    }

    /// Where a list's numbers are, and how many.
    fn sum_list(&mut self, place: &Expr, ty: &ValType, line: u32) -> Result<(String, String), CodegenError> {
        let (mut ptr, have, _, _) = self.emit_place(place, line)?;
        if matches!(have, ValType::Ref { .. }) {
            let r = self.next_reg("sb_ref");
            self.emit_line(format!("{r} = load ptr, ptr {ptr}"));
            ptr = r;
        }
        if let ValType::Array { len, .. } = ty {
            return Ok((ptr, len.to_string()));
        }
        let ir = self.mod_emit.tctx.ir_ty(ty);
        let (whole, data, len) = (self.next_reg("sb_list"), self.next_reg("sb_data"), self.next_reg("sb_len"));
        self.emit_line(format!("{whole} = load {ir}, ptr {ptr}"));
        self.emit_line(format!("{data} = extractvalue {ir} {whole}, 0"));
        self.emit_line(format!("{len} = extractvalue {ir} {whole}, 1"));
        if self.mod_emit.tctx.target.ptr_bits() == 32 {
            let wide = self.next_reg("sb_len");
            self.emit_line(format!("{wide} = zext i32 {len} to i64"));
            return Ok((data, wide));
        }
        Ok((data, len))
    }

    fn sum_node(
        &mut self,
        plan: &SumPlan,
        n: N,
        group: usize,
        fixed: &[String],
        spots: &[(Option<usize>, &Pos, String)],
        k: &str,
        made: &mut Vec<Option<String>>,
    ) -> String {
        if let Some(r) = &made[n] {
            return r.clone();
        }
        let node = &plan.nodes[n];
        let w = node.ty.bits;
        let ty = group_ty(group, w);
        let spot = |list: Option<usize>, p: &Pos| {
            spots.iter().find(|(l, q, _)| *l == list && **q == *p).map(|(_, _, r)| r.clone()).unwrap_or_default()
        };
        let mut sub = |fe: &mut Self, m: N| fe.sum_node(plan, m, group, fixed, spots, k, made);
        let r = match &node.kind {
            Kind::Lit(v) if w == 1 => group_lit(group, w, if *v != 0 { "true" } else { "false" }),
            Kind::Lit(v) => group_lit(group, w, &v.to_string()),
            Kind::Fixed(f) => {
                let one = self.sum_narrow(&fixed[*f], w);
                if group == 1 { one } else { self.sum_everywhere(&one, group, w) }
            }
            Kind::Pos(p) => {
                let r = self.next_reg("sb_pos");
                self.emit_line(format!("{r} = add i64 {}, {k}", spot(None, p)));
                self.sum_narrow(&r, w)
            }
            Kind::Elem(list, p) => {
                let (at, r) = (self.next_reg("sb_ep"), self.next_reg("sb_e"));
                self.emit_line(format!("{at} = getelementptr inbounds i{w}, ptr {}, i64 {k}", spot(Some(*list), p)));
                self.emit_line(format!("{r} = load {ty}, ptr {at}, align {}", w / 8));
                r
            }
            Kind::Cast(m) => {
                let from = plan.nodes[*m].ty;
                let v = sub(self, *m);
                if from.bits == w {
                    v
                } else {
                    let op = if from.bits > w { "trunc" } else if from.signed { "sext" } else { "zext" };
                    let r = self.next_reg("sb_c");
                    self.emit_line(format!("{r} = {op} {} {v} to {ty}", group_ty(group, from.bits)));
                    r
                }
            }
            Kind::Op(op, a, b) => {
                let (a, b) = (sub(self, *a), sub(self, *b));
                let r = self.next_reg("sb_x");
                self.emit_line(format!("{r} = {op} {ty} {a}, {b}"));
                r
            }
            Kind::Cmp(op, a, b) => {
                let of = plan.nodes[*a].ty;
                let (a, b) = (sub(self, *a), sub(self, *b));
                let sign = if of.signed { "s" } else { "u" };
                let pred = match op {
                    BinOp::Eq => "eq".to_string(),
                    BinOp::Neq => "ne".to_string(),
                    BinOp::Lt => format!("{sign}lt"),
                    BinOp::Le => format!("{sign}le"),
                    BinOp::Gt => format!("{sign}gt"),
                    _ => format!("{sign}ge"),
                };
                let r = self.next_reg("sb_if");
                self.emit_line(format!("{r} = icmp {pred} {} {a}, {b}", group_ty(group, of.bits)));
                r
            }
            Kind::Pick(c, a, b) => {
                let (c, a, b) = (sub(self, *c), sub(self, *a), sub(self, *b));
                let r = self.next_reg("sb_sel");
                self.emit_line(format!("{r} = select {} {c}, {ty} {a}, {ty} {b}", group_ty(group, 1)));
                r
            }
        };
        made[n] = Some(r.clone());
        r
    }

    /// One number copied to every lane.
    fn sum_everywhere(&mut self, v: &str, group: usize, w: u16) -> String {
        let (first, all, ty) = (self.next_reg("sb_first"), self.next_reg("sb_same"), group_ty(group, w));
        self.emit_line(format!("{first} = insertelement {ty} poison, i{w} {v}, i64 0"));
        self.emit_line(format!("{all} = shufflevector {ty} {first}, {ty} poison, <{group} x i32> zeroinitializer"));
        all
    }

    fn sum_narrow(&mut self, r: &str, w: u16) -> String {
        if w == 64 {
            return r.to_string();
        }
        let t = self.next_reg("sb_n");
        self.emit_line(format!("{t} = trunc i64 {r} to i{w}"));
        t
    }
}

/// Whether the body writes to one of `names`. With `but_last`, its last line may.
fn assigns_any(b: &Block, names: &[String], but_last: bool) -> bool {
    fn in_step(t: &TailStmt, names: &[String]) -> bool {
        match t {
            TailStmt::Assign { lhs, .. } => one_name(lhs).is_none_or(|n| names.iter().any(|m| m == n)),
            TailStmt::Expr(e) => in_if(e, names),
            _ => false,
        }
    }
    fn in_if(e: &Expr, names: &[String]) -> bool {
        let ExprKind::If { then_block, else_branch, .. } = &e.kind else { return false };
        assigns_any(then_block, names, false)
            || match else_branch {
                Some(ElseBranch::Block(b)) => assigns_any(b, names, false),
                Some(ElseBranch::If(e)) => in_if(e, names),
                None => false,
            }
    }
    let steps = b.stmts.iter().map(|s| match s {
        Stmt::Tail(t) => Some(t),
        _ => None,
    });
    let all: Vec<Option<&TailStmt>> = steps.chain(b.tail.as_deref().map(Some)).collect();
    let n = all.len() - usize::from(but_last && !all.is_empty());
    all[..n].iter().any(|t| t.is_none_or(|t| in_step(t, names)))
}
