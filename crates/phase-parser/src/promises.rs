//! `ensures result <= 10` is checked everywhere a function hands back its answer.
//!
//! Each way out of the function gets the promise as an `assert` on the answer it gives:
//!
//!   fn clamp(x: i64) -> i64 ensures result <= 10 { if x > 10 { 10 } else { x } }
//!
//! reads as `if x > 10 { let result = 10; assert result <= 10; result } else { .. }`. So the program
//! stops when a promise is broken, `phasec verify` can prove each way out on its own, and a way out
//! that can only break the promise is refused (`broken_promises.rs`). The clause stays on the
//! function for whoever reads it. Library source and tools that write code back see it as written.

use crate::settle::{let_stmt, node, var};
use phase_ast::*;
use std::collections::BTreeSet;

struct Promise {
    ret: TypeExpr,
    /// What the answer is called: `result`, unless an input already has that name.
    answer: &'static str,
    clauses: Vec<Expr>,
}

pub(crate) fn keep(prog: &mut Program) {
    for item in &mut prog.items {
        if let ItemBody::Fn(f) = &mut item.body {
            keep_in(f);
        }
    }
}

fn keep_in(f: &mut FnDecl) {
    let Some(ret) = f.sig.ret_type.clone() else { return };
    let mut clauses: Vec<Expr> =
        f.contracts.iter().filter(|c| c.kind == ContractKind::Ensures).map(|c| c.expr.clone()).collect();
    if clauses.is_empty() || matches!(ret.base, BaseType::Unit) {
        return;
    }
    // `let x = 5` inside hides the input `x` the promise is about, so the input is kept aside.
    let mut hidden = BTreeSet::new();
    let mut find = |p: &mut Pattern| bound_by(p, &mut hidden);
    each_block(&mut f.body, &mut Visit { pattern: &mut find, way_out: &mut |_| {} });
    let mut aside = Vec::new();
    for p in f.sig.params.iter().filter(|p| hidden.contains(&p.name)) {
        let kept = format!("__input_{}", p.name);
        clauses.iter_mut().for_each(|c| rename(c, &p.name, &kept));
        aside.push(let_stmt(p.span, false, &kept, var(p.span, &p.name)));
    }
    let taken = f.sig.params.iter().any(|p| p.name == "result");
    let promise = Promise { ret, answer: if taken { "__result" } else { "result" }, clauses };
    let mut way_out = |e: &mut Expr| promise.give(e);
    each_block(&mut f.body, &mut Visit { pattern: &mut |_| {}, way_out: &mut way_out });
    promise.leave(&mut f.body);
    f.body.stmts.splice(0..0, aside);
}

impl Promise {
    /// The end of a block that ends the function.
    fn leave(&self, b: &mut Block) {
        match b.tail.as_deref_mut() {
            Some(TailStmt::Expr(e)) => self.give(e),
            _ => {
                // `match` or `if` that gives the answer may stand as the last line of the block.
                if let Some(Stmt::Tail(TailStmt::Expr(e))) = b.stmts.last_mut() {
                    if matches!(e.kind, ExprKind::Match { .. } | ExprKind::If { else_branch: Some(_), .. }) && b.tail.is_none() {
                        self.give(e);
                    }
                }
            }
        }
    }

    /// `e` is an answer. Each branch of an `if` or `match` is a way out of its own.
    fn give(&self, e: &mut Expr) {
        match &mut e.kind {
            ExprKind::If { then_block, else_branch: Some(other), .. } => {
                self.leave(then_block);
                match other {
                    ElseBranch::Block(b) => self.leave(b),
                    ElseBranch::If(e) => self.give(e),
                }
            }
            ExprKind::Match { arms, .. } => arms.iter_mut().for_each(|a| self.give(&mut a.body)),
            ExprKind::Block(b) if b.tail.is_some() => self.leave(b),
            // `stop("..")` and an empty block give no answer.
            ExprKind::Block(_) => {}
            ExprKind::Call { callee, .. } if matches!(&callee.kind, ExprKind::Path(p) if p.segments == ["stop"]) => {}
            _ => {
                let span = e.span;
                let answer = std::mem::replace(e, node(span, ExprKind::Unit));
                let mut named = let_stmt(span, false, self.answer, answer);
                if let Stmt::Tail(TailStmt::Let { ty, .. }) = &mut named {
                    *ty = Some(self.ret.clone());
                }
                let checks = self.clauses.iter().map(|c| {
                    Stmt::Tail(TailStmt::Assert { id: NodeId(0), span: c.span, cond: c.clone() })
                });
                let stmts = std::iter::once(named).chain(checks).collect();
                let tail = Some(Box::new(TailStmt::Expr(var(span, self.answer))));
                e.kind = ExprKind::Block(Block { id: NodeId(0), span, stmts, tail });
            }
        }
    }
}

struct Visit<'a> {
    pattern: &'a mut dyn FnMut(&mut Pattern),
    /// The value of each `return`.
    way_out: &'a mut dyn FnMut(&mut Expr),
}

fn bound_by(p: &Pattern, names: &mut BTreeSet<String>) {
    match &p.kind {
        PatternKind::Path(path) if path.segments.len() == 1 => {
            names.insert(path.segments[0].clone());
        }
        PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => ps.iter().for_each(|p| bound_by(p, names)),
        _ => {}
    }
}

fn each_block(b: &mut Block, v: &mut Visit) {
    for s in &mut b.stmts {
        match s {
            Stmt::Tail(t) => each_tail(t, v),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => each_block(body, v),
            Stmt::While { cond, body, .. } => {
                each_expr(cond, v);
                each_block(body, v);
            }
            Stmt::ParFor { iter, body, .. } | Stmt::For { iter, body, .. } => {
                each_expr(iter, v);
                each_block(body, v);
            }
        }
    }
    if let Some(t) = &mut b.tail {
        each_tail(t, v);
    }
}

fn each_tail(t: &mut TailStmt, v: &mut Visit) {
    match t {
        TailStmt::Let { pattern, init, .. } => {
            each_expr(init, v);
            (v.pattern)(pattern);
        }
        TailStmt::Assign { lhs, rhs, .. } => {
            each_expr(lhs, v);
            each_expr(rhs, v);
        }
        TailStmt::Return { value: Some(e), .. } => {
            each_expr(e, v);
            (v.way_out)(e);
        }
        TailStmt::Break { value: Some(e), .. } | TailStmt::Expr(e) => each_expr(e, v),
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => each_expr(cond, v),
        _ => {}
    }
}

fn each_expr(e: &mut Expr, v: &mut Visit) {
    match &mut e.kind {
        ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter_mut().for_each(|x| each_expr(x, v)),
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => each_block(b, v),
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => each_expr(expr, v),
        ExprKind::Alloc { size, .. } => each_expr(size, v),
        ExprKind::FieldAccess { target, .. } => each_expr(target, v),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            each_expr(lhs, v);
            each_expr(rhs, v);
        }
        ExprKind::Index { target, indices } => {
            each_expr(target, v);
            indices.iter_mut().for_each(|x| each_expr(x, v));
        }
        ExprKind::Call { callee, args, .. } => {
            each_expr(callee, v);
            args.iter_mut().for_each(|a| each_expr(&mut a.value, v));
        }
        ExprKind::If { cond, then_block, else_branch } => {
            each_expr(cond, v);
            each_block(then_block, v);
            match else_branch {
                Some(ElseBranch::Block(b)) => each_block(b, v),
                Some(ElseBranch::If(x)) => each_expr(x, v),
                None => {}
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            each_expr(scrutinee, v);
            for a in arms {
                (v.pattern)(&mut a.pattern);
                each_expr(&mut a.body, v);
            }
        }
        // `return` can't leave the function from a parallel sum or from a rule such as `|x| ..`.
        _ => {}
    }
}

fn rename(e: &mut Expr, from: &str, to: &str) {
    if let ExprKind::Path(p) = &mut e.kind {
        if p.segments == [from] {
            p.segments[0] = to.to_string();
        }
        return;
    }
    match &mut e.kind {
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => rename(expr, from, to),
        ExprKind::FieldAccess { target, .. } => rename(target, from, to),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            rename(lhs, from, to);
            rename(rhs, from, to);
        }
        ExprKind::Index { target, indices } => {
            rename(target, from, to);
            indices.iter_mut().for_each(|x| rename(x, from, to));
        }
        ExprKind::Call { callee, args, .. } => {
            rename(callee, from, to);
            args.iter_mut().for_each(|a| rename(&mut a.value, from, to));
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter_mut().for_each(|x| rename(x, from, to)),
        _ => {}
    }
}
