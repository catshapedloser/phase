//! Calls that plainly break what the function asks for, such as `half(0)` when `half` has
//! `requires n > 0`. The answer is known before the program runs, so it is refused.
//!
//! Only what is certain counts: literals, `let` names that can't change, constants, fixed lengths,
//! and what a function's own `requires` says about its parameters. Everything else is left to the
//! check that runs with the program. A call is refused when running it could only ever stop the
//! program. An answer that plainly breaks the function's own `ensures` is refused the same way.
//! Code that is known not to run (`if DEBUG { .. }` with `DEBUG` false) is passed over.

use std::collections::HashMap;

use phase_ast::*;
use phase_lexer::Span;

use crate::{HirType, TypeDiag, TypedHir};

/// What is known of a value. Whole numbers are known as a range, both ends included.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Known {
    Int(i128, i128),
    Num(f64),
    Bool(bool),
    /// A text or list of this length.
    Long(i128),
}

struct Asks<'a> {
    params: &'a [Param],
    rules: Vec<&'a Expr>,
}

struct Walk<'a> {
    hir: &'a TypedHir,
    asks: HashMap<&'a str, Asks<'a>>,
    /// Names in scope, the newest last. `None` is a name nothing is known about.
    names: Vec<(&'a str, Option<Known>)>,
    /// The first so many of those are the program's constants.
    consts: usize,
    /// The program has no `stop` of its own, so `stop(..)` ends it.
    stop_ends: bool,
    /// The `ensures` of the function being read. The parser puts them on each answer it gives.
    ensures: &'a [ContractClause],
    /// Where the answer being checked is written.
    answer_at: Option<Span>,
    found: Vec<TypeDiag>,
}

pub(crate) fn find(prog: &Program, hir: &TypedHir) -> Vec<TypeDiag> {
    let mut asks = HashMap::new();
    for item in &prog.items {
        let (name, params, contracts) = match &item.body {
            ItemBody::Fn(f) => (&f.sig.name, &f.sig.params, &f.contracts),
            ItemBody::QKernel(q) => (&q.name, &q.params, &q.contracts),
            _ => continue,
        };
        let rules = rules_of(contracts);
        if !rules.is_empty() {
            asks.insert(name.as_str(), Asks { params, rules });
        }
    }
    let promises = |i: &Item| matches!(&i.body, ItemBody::Fn(f) if f.contracts.iter().any(|c| c.kind == ContractKind::Ensures));
    if asks.is_empty() && !prog.items.iter().any(promises) {
        return Vec::new();
    }
    let stop_ends = !prog.items.iter().any(|i| matches!(&i.body, ItemBody::Fn(f) if f.sig.name == "stop"));
    let mut walk = Walk { hir, asks, names: Vec::new(), consts: 0, stop_ends, ensures: &[], answer_at: None, found: Vec::new() };
    for item in &prog.items {
        if let ItemBody::Const { name, value, .. } = &item.body {
            let known = walk.value(value);
            walk.names.push((name, known));
        }
    }
    walk.consts = walk.names.len();
    for item in &prog.items {
        if let ItemBody::Fn(f) = &item.body {
            let mark = walk.names.len();
            for p in &f.sig.params {
                walk.names.push((&p.name, None));
            }
            for rule in rules_of(&f.contracts) {
                walk.learn(rule, &f.sig.params);
            }
            walk.ensures = &f.contracts;
            walk.block(&f.body);
            walk.names.truncate(mark);
        }
    }
    walk.found
}

fn rules_of(contracts: &[ContractClause]) -> Vec<&Expr> {
    let mut rules = Vec::new();
    for c in contracts.iter().filter(|c| c.kind == ContractKind::Requires) {
        split_and(&c.expr, &mut rules);
    }
    rules
}

fn split_and<'a>(e: &'a Expr, out: &mut Vec<&'a Expr>) {
    match &e.kind {
        ExprKind::Binary { op: BinOp::AndAnd, lhs, rhs } => {
            split_and(lhs, out);
            split_and(rhs, out);
        }
        _ => out.push(e),
    }
}

fn one_name(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(&p.segments[0]),
        _ => None,
    }
}

/// The smallest and largest number a type can hold.
fn room(ty: &HirType) -> Option<(i128, i128)> {
    match ty {
        HirType::Int(bits) if (1..=64).contains(bits) => {
            let half = 1i128 << (*bits as u32 - 1);
            Some((-half, half - 1))
        }
        HirType::UInt(bits) if (1..=64).contains(bits) => Some((0, (1i128 << *bits as u32) - 1)),
        _ => None,
    }
}

impl<'a> Walk<'a> {
    fn known(&self, name: &str) -> Option<Known> {
        self.names.iter().rev().find(|(n, _)| *n == name).and_then(|(_, k)| *k)
    }

    /// A number that has to fit the type written there. One that wouldn't is not known.
    fn fits(&self, id: NodeId, lo: i128, hi: i128) -> Option<Known> {
        let (least, most) = room(self.hir.node_types.get(&id)?)?;
        (least <= lo && lo <= hi && hi <= most).then_some(Known::Int(lo, hi))
    }

    fn value(&self, e: &Expr) -> Option<Known> {
        use Known::*;
        match &e.kind {
            ExprKind::Literal(Literal::Int { value, .. }) => Some(Int(*value as i128, *value as i128)),
            ExprKind::Literal(Literal::Float { value, .. }) => Some(Num(*value)),
            ExprKind::Literal(Literal::Bool(b)) => Some(Bool(*b)),
            ExprKind::Literal(Literal::Str(s)) => Some(Long(s.len() as i128)),
            ExprKind::Array(es) => Some(Long(es.len() as i128)),
            ExprKind::Path(p) if p.segments.len() == 1 => self.known(&p.segments[0]),
            ExprKind::Unary { op: UnaryOp::Ref, expr } => match self.value(expr)? {
                Long(n) => Some(Long(n)),
                _ => None,
            },
            ExprKind::Unary { op: UnaryOp::Not, expr } => match self.value(expr)? {
                Bool(b) => Some(Bool(!b)),
                _ => None,
            },
            ExprKind::Unary { op: UnaryOp::Neg, expr } => match self.value(expr)? {
                Int(lo, hi) => self.fits(e.id, -hi, -lo),
                Num(x) => Some(Num(-x)),
                _ => None,
            },
            ExprKind::FieldAccess { target, field } if field == "len" => self.length(target),
            ExprKind::Call { callee, args, .. } if args.is_empty() => match &callee.kind {
                ExprKind::FieldAccess { target, field } if field == "len" => self.length(target),
                _ => None,
            },
            ExprKind::Cast { expr, .. } => match self.value(expr)? {
                Int(lo, hi) => self.fits(e.id, lo, hi),
                _ => None,
            },
            ExprKind::Binary { op, lhs, rhs } => self.sum_or_compare(e.id, *op, lhs, rhs),
            _ => None,
        }
    }

    fn length(&self, e: &Expr) -> Option<Known> {
        match self.value(e)? {
            Known::Long(n) => Some(Known::Int(n, n)),
            _ => None,
        }
    }

    fn sum_or_compare(&self, id: NodeId, op: BinOp, lhs: &Expr, rhs: &Expr) -> Option<Known> {
        use Known::*;
        let (l, r) = (self.value(lhs), self.value(rhs));
        // One side can settle these two alone.
        match (op, l, r) {
            (BinOp::AndAnd, Some(Bool(false)), _) | (BinOp::AndAnd, _, Some(Bool(false))) => {
                return Some(Bool(false));
            }
            (BinOp::OrOr, Some(Bool(true)), _) | (BinOp::OrOr, _, Some(Bool(true))) => {
                return Some(Bool(true));
            }
            _ => {}
        }
        match (l?, r?) {
            (Bool(a), Bool(b)) => match op {
                BinOp::AndAnd | BinOp::OrOr => Some(Bool(b)),
                BinOp::Eq => Some(Bool(a == b)),
                BinOp::Neq => Some(Bool(a != b)),
                _ => None,
            },
            (Num(a), Num(b)) => Some(Bool(match op {
                BinOp::Lt => a < b,
                BinOp::Le => a <= b,
                BinOp::Gt => a > b,
                BinOp::Ge => a >= b,
                BinOp::Eq => a == b,
                BinOp::Neq => a != b,
                _ => return None,
            })),
            (Int(a, b), Int(c, d)) => {
                let settled = |yes: bool, no: bool| (yes || no).then_some(Bool(yes));
                match op {
                    BinOp::Lt => settled(b < c, a >= d),
                    BinOp::Le => settled(b <= c, a > d),
                    BinOp::Gt => settled(a > d, b <= c),
                    BinOp::Ge => settled(a >= d, b < c),
                    BinOp::Eq => settled(a == b && c == d && a == c, b < c || d < a),
                    BinOp::Neq => settled(b < c || d < a, a == b && c == d && a == c),
                    BinOp::Add => self.fits(id, a + c, b + d),
                    BinOp::Sub => self.fits(id, a - d, b - c),
                    BinOp::Mul => {
                        // Two 64 bit numbers can multiply to more than even an i128 holds.
                        let ends = [(a, c), (a, d), (b, c), (b, d)].map(|(x, y)| x.checked_mul(y));
                        let ends = ends.into_iter().collect::<Option<Vec<_>>>()?;
                        self.fits(id, *ends.iter().min()?, *ends.iter().max()?)
                    }
                    BinOp::Div if a == b && c == d && c != 0 => self.fits(id, a / c, a / c),
                    BinOp::Rem if a == b && c == d && c != 0 => self.fits(id, a % c, a % c),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Takes in what a function's own rule says: inside `requires n > 0`, `n` is 1 or more.
    fn learn(&mut self, rule: &Expr, params: &'a [Param]) {
        let ExprKind::Binary { op, lhs, rhs } = &rule.kind else { return };
        let (name, op, edge) = match (one_name(lhs), one_name(rhs)) {
            (Some(name), _) => (name, *op, self.value(rhs)),
            (_, Some(name)) => {
                let turned = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::Le => BinOp::Ge,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::Ge => BinOp::Le,
                    same => *same,
                };
                (name, turned, self.value(lhs))
            }
            _ => return,
        };
        let Some(p) = params.iter().find(|p| p.name == name && !p.is_mut) else { return };
        let (Some(Known::Int(least, most)), Some((mut lo, mut hi))) =
            (edge, self.hir.node_types.get(&p.id).and_then(room))
        else {
            return;
        };
        if let Some(Known::Int(a, b)) = self.known(name) {
            (lo, hi) = (a, b);
        }
        match op {
            BinOp::Gt => lo = lo.max(least + 1),
            BinOp::Ge => lo = lo.max(least),
            BinOp::Lt => hi = hi.min(most - 1),
            BinOp::Le => hi = hi.min(most),
            BinOp::Eq => (lo, hi) = (lo.max(least), hi.min(most)),
            _ => return,
        }
        if let Some(slot) = self.names.iter_mut().rev().find(|(n, _)| *n == name) {
            slot.1 = (lo <= hi).then_some(Known::Int(lo, hi));
        }
    }

    /// Reads a block in order. True when nothing after it can run.
    fn block(&mut self, b: &'a Block) -> bool {
        let mark = self.names.len();
        let mut over = b.stmts.iter().any(|s| self.stmt(s));
        if !over {
            over = b.tail.as_deref().is_some_and(|t| self.tail(t));
        }
        self.names.truncate(mark);
        over
    }

    fn stmt(&mut self, s: &'a Stmt) -> bool {
        match s {
            Stmt::Tail(t) => return self.tail(t),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => return self.block(body),
            Stmt::ParFor { var, iter, body, .. } => self.each(var, None, iter, body),
            Stmt::For { var, pair_var, iter, body, .. } => {
                self.each(var, pair_var.as_ref().map(|(_, n, _)| n.as_str()), iter, body)
            }
            Stmt::While { cond, body, .. } => {
                self.expr(cond);
                if self.value(cond) != Some(Known::Bool(false)) {
                    self.block(body);
                }
            }
        }
        false
    }

    fn each(&mut self, var: &'a str, pair: Option<&'a str>, iter: &'a Expr, body: &'a Block) {
        self.expr(iter);
        if let ExprKind::Range { inclusive, start, end } = &iter.kind {
            if let (Some(Known::Int(lo, _)), Some(Known::Int(_, hi))) = (self.value(start), self.value(end)) {
                if lo > hi || (lo == hi && !inclusive) {
                    return;
                }
            }
        }
        let mark = self.names.len();
        self.names.push((var, None));
        self.names.extend(pair.map(|p| (p, None)));
        self.block(body);
        self.names.truncate(mark);
    }

    fn tail(&mut self, t: &'a TailStmt) -> bool {
        match t {
            TailStmt::Let { is_mut, pattern, init, .. } => {
                let over = self.expr(init);
                let fixed = !is_mut || matches!(init.kind, ExprKind::Array(_));
                let known = if fixed { self.value(init) } else { None };
                match &pattern.kind {
                    PatternKind::Path(p) if p.segments.len() == 1 => {
                        if p.segments[0].ends_with("result") {
                            self.answer_at = Some(init.span);
                        }
                        self.names.push((&p.segments[0], known))
                    }
                    _ => self.unknown_names(pattern),
                }
                over
            }
            TailStmt::Assign { lhs, rhs, .. } => {
                let left = self.expr(lhs);
                self.expr(rhs) || left
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                value.iter().for_each(|v| {
                    self.expr(v);
                });
                true
            }
            TailStmt::Continue { .. } => true,
            TailStmt::Assert { cond, span, .. } => {
                self.answer(cond, *span);
                self.expr(cond)
            }
            TailStmt::Invariant { cond, .. } => self.expr(cond),
            TailStmt::Expr(e) => self.expr(e),
        }
    }

    fn unknown_names(&mut self, p: &'a Pattern) {
        match &p.kind {
            PatternKind::Path(path) if path.segments.len() == 1 => self.names.push((&path.segments[0], None)),
            PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
                ps.iter().for_each(|p| self.unknown_names(p));
            }
            _ => {}
        }
    }

    /// Whether `e` leans on anything known, so that some arms of a `match` on it may never run.
    fn leans_on_known(&self, e: &Expr) -> bool {
        self.value(e).is_some()
            || match &e.kind {
                ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter().any(|e| self.leans_on_known(e)),
                ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => self.leans_on_known(expr),
                ExprKind::Binary { lhs, rhs, .. } => self.leans_on_known(lhs) || self.leans_on_known(rhs),
                _ => false,
            }
    }

    /// Reads an expression in the order it runs. True when nothing after it can run.
    fn expr(&mut self, e: &'a Expr) -> bool {
        match &e.kind {
            ExprKind::Literal(_)
            | ExprKind::Path(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => false,
            ExprKind::Tuple(es) | ExprKind::Array(es) => self.all(es),
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => self.block(b),
            ExprKind::Alloc { size, .. } => self.expr(size),
            ExprKind::TensorNew { dims, args, .. } => {
                let over = self.all(dims);
                self.all(args.iter().map(|a| &a.value)) || over
            }
            ExprKind::MpsNew { length, chi, args, .. } => {
                let over = self.all([&**length, &**chi]);
                self.all(args.iter().map(|a| &a.value)) || over
            }
            ExprKind::Unary { expr, .. }
            | ExprKind::Cast { expr, .. }
            | ExprKind::FieldAccess { target: expr, .. } => self.expr(expr),
            ExprKind::Binary { op: BinOp::AndAnd | BinOp::OrOr, lhs, rhs } => {
                let over = self.expr(lhs);
                // The right side of `n > 0 && half(n) > 1` doesn't run when the left side settles it.
                let settled = Some(Known::Bool(matches!(&e.kind, ExprKind::Binary { op: BinOp::OrOr, .. })));
                if self.value(lhs) != settled {
                    self.expr(rhs);
                }
                over
            }
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                self.all([&**lhs, &**rhs])
            }
            ExprKind::Index { target, indices } => {
                let over = self.expr(target);
                self.all(indices) || over
            }
            ExprKind::Call { callee, args, .. } => {
                let over = self.expr(callee);
                let over = self.all(args.iter().map(|a| &a.value)) || over;
                if !over {
                    self.call(e, callee, args);
                }
                over || match one_name(callee) {
                    Some("stop") => self.stop_ends && self.names.iter().all(|(n, _)| *n != "stop"),
                    Some(name) => name == "__phase_std_stop",
                    None => false,
                }
            }
            ExprKind::If { cond, then_block, else_branch } => {
                if self.expr(cond) {
                    return true;
                }
                let picked = self.value(cond);
                let yes = picked != Some(Known::Bool(false)) && self.block(then_block);
                let no = picked != Some(Known::Bool(true))
                    && match else_branch {
                        Some(ElseBranch::Block(b)) => self.block(b),
                        Some(ElseBranch::If(e)) => self.expr(e),
                        None => false,
                    };
                match picked {
                    Some(Known::Bool(true)) => yes,
                    Some(Known::Bool(false)) => no,
                    _ => yes && no,
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                let over = self.expr(scrutinee);
                if !over && !self.leans_on_known(scrutinee) {
                    for arm in arms {
                        let mark = self.names.len();
                        self.unknown_names(&arm.pattern);
                        self.expr(&arm.body);
                        self.names.truncate(mark);
                    }
                }
                over
            }
            ExprKind::ParReduce { init, var, iter, body, .. } => {
                let over = self.expr(init);
                self.each(var, None, iter, body);
                over
            }
            ExprKind::Closure { params, body, .. } => {
                let mark = self.names.len();
                self.names.extend(params.iter().map(|p| (p.name.as_str(), None)));
                self.expr(body);
                self.names.truncate(mark);
                false
            }
        }
    }

    fn all(&mut self, es: impl IntoIterator<Item = &'a Expr>) -> bool {
        let mut over = false;
        for e in es {
            over |= self.expr(e);
        }
        over
    }

    /// What the function gets to see of `arg`. A number its parameter can't hold is not known.
    fn handed_over(&self, arg: &Expr, p: &Param) -> Option<Known> {
        let ty = self.hir.node_types.get(&p.id);
        match self.value(arg)? {
            Known::Int(lo, hi) => {
                let (least, most) = room(ty?)?;
                (least <= lo && hi <= most).then_some(Known::Int(lo, hi))
            }
            Known::Num(x) => matches!(ty?, HirType::Float(64)).then_some(Known::Num(x)),
            other => Some(other),
        }
    }

    /// `let result = 11` and then the function's own `ensures result <= 10`.
    fn answer(&mut self, cond: &Expr, at: Span) {
        if !self.ensures.iter().any(|c| c.kind == ContractKind::Ensures && c.expr.span == at) {
            return;
        }
        let mut rules = Vec::new();
        split_and(cond, &mut rules);
        let Some(rule) = rules.into_iter().find(|r| self.value(r) == Some(Known::Bool(false))) else { return };
        let answer = self.known("result").filter(|_| mentions(rule, "result"));
        let said = answer.map(|k| format!(", but one of its answers {}", in_words(k))).unwrap_or_default();
        self.found.push(TypeDiag {
            code: "E_BROKEN_ENSURES".into(),
            message: format!("this function promises `{}`{said}", in_source(rule)),
            span: self.answer_at.unwrap_or(at),
            node_id: None,
        });
    }

    fn call(&mut self, call: &'a Expr, callee: &'a Expr, args: &'a [Arg]) {
        let method = self.hir.resolved_method_calls.get(&call.id);
        let (name, receiver) = match (&callee.kind, method) {
            (ExprKind::FieldAccess { target, .. }, Some(name)) => (name.as_str(), Some(&**target)),
            _ => match one_name(callee) {
                Some(name) if self.names.iter().all(|(n, _)| *n != name) => (name, None),
                _ => return,
            },
        };
        let Some(asks) = self.asks.get(name) else { return };
        if asks.params.len() != args.len() + receiver.iter().count() {
            return;
        }
        let mut given: Vec<(&'a str, Option<Known>)> = Vec::new();
        let mut in_order = receiver.into_iter().chain(args.iter().filter(|a| a.name.is_none()).map(|a| &a.value));
        for p in asks.params {
            let named = args.iter().find(|a| a.name.as_deref() == Some(p.name.as_str())).map(|a| &a.value);
            let Some(arg) = named.or_else(|| in_order.next()) else { return };
            given.push((&p.name, self.handed_over(arg, p)));
        }
        // The rule is read inside the function called: it sees its parameters and the constants.
        let inside = Walk {
            hir: self.hir,
            asks: HashMap::new(),
            names: self.names[..self.consts].iter().copied().chain(given).collect(),
            consts: self.consts,
            stop_ends: true,
            ensures: &[],
            answer_at: None,
            found: Vec::new(),
        };
        let broken = asks.rules.iter().find(|r| inside.value(r) == Some(Known::Bool(false)));
        if let Some(rule) = broken {
            let mut said = String::new();
            for p in asks.params {
                if let (true, Some(k)) = (mentions(rule, &p.name), inside.known(&p.name)) {
                    said.push_str(if said.is_empty() { ", but here " } else { " and " });
                    said.push_str(&format!("`{}` {}", p.name, in_words(k)));
                }
            }
            let short = name.rsplit("__").next().unwrap_or(name);
            self.found.push(TypeDiag {
                code: "E_BROKEN_REQUIRES".into(),
                message: format!("`{short}` needs `{}`{said}", in_source(rule)),
                span: call.span,
                node_id: Some(call.id),
            });
        }
    }
}

fn mentions(e: &Expr, name: &str) -> bool {
    match &e.kind {
        ExprKind::Path(_) => one_name(e) == Some(name),
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } | ExprKind::FieldAccess { target: expr, .. } => {
            mentions(expr, name)
        }
        ExprKind::Binary { lhs, rhs, .. } => mentions(lhs, name) || mentions(rhs, name),
        ExprKind::Call { callee, args, .. } => {
            mentions(callee, name) || args.iter().any(|a| mentions(&a.value, name))
        }
        _ => false,
    }
}

fn in_words(k: Known) -> String {
    const FAR: i128 = 1 << 62;
    match k {
        Known::Int(lo, hi) if lo == hi => format!("is {lo}"),
        Known::Int(lo, hi) if lo < -FAR => format!("is at most {hi}"),
        Known::Int(lo, hi) if hi > FAR => format!("is at least {lo}"),
        Known::Int(lo, hi) => format!("is between {lo} and {hi}"),
        Known::Num(x) => format!("is {x:?}"),
        Known::Bool(b) => format!("is {b}"),
        Known::Long(n) => format!("has length {n}"),
    }
}

/// A rule the way a person would type it.
fn in_source(e: &Expr) -> String {
    let inner = |x: &Expr| match &x.kind {
        ExprKind::Binary { .. } => format!("({})", in_source(x)),
        _ => in_source(x),
    };
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => value.to_string(),
        ExprKind::Literal(Literal::Float { raw, .. }) => raw.clone(),
        ExprKind::Literal(Literal::Bool(b)) => b.to_string(),
        ExprKind::Literal(Literal::Str(s)) => format!("{s:?}"),
        ExprKind::Path(p) => p.segments.join("::"),
        ExprKind::Unary { op, expr } => format!("{}{}", op.as_str(), inner(expr)),
        ExprKind::Binary { op: op @ (BinOp::AndAnd | BinOp::OrOr), lhs, rhs } => {
            format!("{} {} {}", in_source(lhs), op.as_str(), in_source(rhs))
        }
        ExprKind::Binary { op, lhs, rhs } => format!("{} {} {}", inner(lhs), op.as_str(), inner(rhs)),
        ExprKind::Cast { expr, .. } => inner(expr),
        ExprKind::FieldAccess { target, field } => format!("{}.{field}", inner(target)),
        ExprKind::Call { callee, args, .. } => {
            let args: Vec<String> = args.iter().map(|a| in_source(&a.value)).collect();
            format!("{}({})", in_source(callee), args.join(", "))
        }
        _ => "..".to_string(),
    }
}
