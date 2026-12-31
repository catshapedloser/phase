//! Lowers match expressions whose patterns contain negative integer literals,
//! arithmetic const expressions, or `None` const aliases so codegen handles
//! them without needing changes to `emit.rs`.

use std::collections::{HashMap, HashSet};

use phase_ast::*;
use phase_lexer::Span;

#[derive(Clone, Debug)]
enum ConstVal {
    Int {
        value: u128,
        suffix: Option<String>,
        neg: bool,
    },
    Bool(bool),
    Char(char),
    NoneVariant,
}

fn const_int_i128(value: u128, neg: bool) -> Option<i128> {
    let mag = i128::try_from(value).ok()?;
    if neg {
        mag.checked_neg()
    } else {
        Some(mag)
    }
}

fn const_val_eq(a: &ConstVal, b: &ConstVal) -> Option<bool> {
    match (a, b) {
        (
            ConstVal::Int { value: va, neg: na, .. },
            ConstVal::Int { value: vb, neg: nb, .. },
        ) => Some(const_int_i128(*va, *na)? == const_int_i128(*vb, *nb)?),
        (ConstVal::Bool(x), ConstVal::Bool(y)) => Some(x == y),
        (ConstVal::Char(x), ConstVal::Char(y)) => Some(x == y),
        (ConstVal::NoneVariant, ConstVal::NoneVariant) => Some(true),
        _ => None,
    }
}

fn match_const_pat(
    pat: &Pattern,
    scrut: &ConstVal,
    raw_consts: &HashMap<String, Expr>,
    raw_fns: &HashMap<String, FnDecl>,
    arm_locals: &mut HashMap<String, ConstVal>,
    depth: usize,
) -> Option<bool> {
    match &pat.kind {
        PatternKind::Wildcard => Some(true),
        PatternKind::Int { value, suffix, raw } => {
            let pv = ConstVal::Int {
                value: *value,
                suffix: suffix.clone(),
                neg: raw.starts_with('-') && *value != 0,
            };
            const_val_eq(scrut, &pv)
        }
        PatternKind::Bool(b) => const_val_eq(scrut, &ConstVal::Bool(*b)),
        PatternKind::Char(c) => const_val_eq(scrut, &ConstVal::Char(*c)),
        PatternKind::Path(p) if p.segments.len() == 1 => {
            let name = &p.segments[0];
            if name == "None" {
                return const_val_eq(scrut, &ConstVal::NoneVariant);
            }
            if let Some(cexpr) = raw_consts.get(name) {
                let cv = eval_const(cexpr, raw_consts, raw_fns, &HashMap::new(), depth + 1)?;
                return const_val_eq(scrut, &cv);
            }
            arm_locals.insert(name.clone(), scrut.clone());
            Some(true)
        }
        _ => None,
    }
}

fn eval_const_block(
    blk: &Block,
    raw_consts: &HashMap<String, Expr>,
    raw_fns: &HashMap<String, FnDecl>,
    locals: &HashMap<String, ConstVal>,
    depth: usize,
) -> Option<ConstVal> {
    if depth > 24 {
        return None;
    }
    let mut env = locals.clone();
    for st in &blk.stmts {
        match st {
            Stmt::Tail(TailStmt::Let { pattern, init, .. }) => {
                let v = eval_const(init, raw_consts, raw_fns, &env, depth + 1)?;
                match &pattern.kind {
                    PatternKind::Wildcard => {}
                    PatternKind::Path(p) if p.segments.len() == 1 => {
                        env.insert(p.segments[0].clone(), v);
                    }
                    _ => return None,
                }
            }
            Stmt::Tail(TailStmt::Return { value: Some(e), .. }) => {
                return eval_const(e, raw_consts, raw_fns, &env, depth + 1);
            }
            Stmt::Tail(TailStmt::Expr(e)) => {
                let _ = eval_const(e, raw_consts, raw_fns, &env, depth + 1)?;
            }
            _ => return None,
        }
    }
    match blk.tail.as_deref()? {
        TailStmt::Expr(e) | TailStmt::Return { value: Some(e), .. } => {
            eval_const(e, raw_consts, raw_fns, &env, depth + 1)
        }
        _ => None,
    }
}

fn eval_const(
    expr: &Expr,
    raw_consts: &HashMap<String, Expr>,
    raw_fns: &HashMap<String, FnDecl>,
    locals: &HashMap<String, ConstVal>,
    depth: usize,
) -> Option<ConstVal> {
    if depth > 24 {
        return None;
    }
    match &expr.kind {
        ExprKind::Literal(Literal::Int { value, suffix, .. }) => Some(ConstVal::Int {
            value: *value,
            suffix: suffix.clone(),
            neg: false,
        }),
        ExprKind::Literal(Literal::Bool(b)) => Some(ConstVal::Bool(*b)),
        ExprKind::Literal(Literal::Char(c)) => Some(ConstVal::Char(*c)),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => match eval_const(inner, raw_consts, raw_fns, locals, depth + 1)? {
            ConstVal::Int { value, suffix, neg } => Some(ConstVal::Int {
                value,
                suffix,
                neg: if value == 0 { false } else { !neg },
            }),
            _ => None,
        },
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => match eval_const(inner, raw_consts, raw_fns, locals, depth + 1)? {
            ConstVal::Bool(b) => Some(ConstVal::Bool(!b)),
            _ => None,
        },
        ExprKind::Binary { op, lhs, rhs } => {
            if matches!(op, BinOp::AndAnd | BinOp::OrOr) {
                let ConstVal::Bool(lb) =
                    eval_const(lhs, raw_consts, raw_fns, locals, depth + 1)?
                else {
                    return None;
                };
                if matches!(op, BinOp::AndAnd) && !lb {
                    return Some(ConstVal::Bool(false));
                }
                if matches!(op, BinOp::OrOr) && lb {
                    return Some(ConstVal::Bool(true));
                }
                let ConstVal::Bool(rb) =
                    eval_const(rhs, raw_consts, raw_fns, locals, depth + 1)?
                else {
                    return None;
                };
                return Some(ConstVal::Bool(rb));
            }
            let lv = eval_const(lhs, raw_consts, raw_fns, locals, depth + 1)?;
            let rv = eval_const(rhs, raw_consts, raw_fns, locals, depth + 1)?;
            match (lv, rv) {
                (
                    ConstVal::Int {
                        value: a,
                        suffix: sa,
                        neg: na,
                    },
                    ConstVal::Int {
                        value: b,
                        suffix: sb,
                        neg: nb,
                    },
                ) => {
                    let ai = const_int_i128(a, na)?;
                    let bi = const_int_i128(b, nb)?;
                    match op {
                        BinOp::Eq => return Some(ConstVal::Bool(ai == bi)),
                        BinOp::Neq => return Some(ConstVal::Bool(ai != bi)),
                        BinOp::Lt => return Some(ConstVal::Bool(ai < bi)),
                        BinOp::Le => return Some(ConstVal::Bool(ai <= bi)),
                        BinOp::Gt => return Some(ConstVal::Bool(ai > bi)),
                        BinOp::Ge => return Some(ConstVal::Bool(ai >= bi)),
                        _ => {}
                    }
                    let out = match op {
                        BinOp::Add => ai.checked_add(bi)?,
                        BinOp::Sub => ai.checked_sub(bi)?,
                        BinOp::Mul => ai.checked_mul(bi)?,
                        BinOp::Div if bi != 0 => ai.checked_div(bi)?,
                        BinOp::Rem if bi != 0 => ai.checked_rem(bi)?,
                        _ => return None,
                    };
                    Some(ConstVal::Int {
                        value: out.unsigned_abs(),
                        suffix: sa.or(sb),
                        neg: out < 0,
                    })
                }
                (ConstVal::Bool(a), ConstVal::Bool(b)) => match op {
                    BinOp::Eq => Some(ConstVal::Bool(a == b)),
                    BinOp::Neq => Some(ConstVal::Bool(a != b)),
                    _ => None,
                },
                (ConstVal::Char(a), ConstVal::Char(b)) => match op {
                    BinOp::Eq => Some(ConstVal::Bool(a == b)),
                    BinOp::Neq => Some(ConstVal::Bool(a != b)),
                    _ => None,
                },
                _ => None,
            }
        }
        ExprKind::Path(p) if p.segments.len() == 1 => {
            if let Some(v) = locals.get(&p.segments[0]) {
                Some(v.clone())
            } else if p.segments[0] == "None" {
                Some(ConstVal::NoneVariant)
            } else {
                let inner = raw_consts.get(&p.segments[0])?;
                eval_const(inner, raw_consts, raw_fns, &HashMap::new(), depth + 1)
            }
        }
        ExprKind::Block(blk) => eval_const_block(blk, raw_consts, raw_fns, locals, depth + 1),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            let ConstVal::Bool(c) =
                eval_const(cond, raw_consts, raw_fns, locals, depth + 1)?
            else {
                return None;
            };
            if c {
                eval_const_block(then_block, raw_consts, raw_fns, locals, depth + 1)
            } else {
                match else_branch.as_ref()? {
                    ElseBranch::Block(b) => {
                        eval_const_block(b, raw_consts, raw_fns, locals, depth + 1)
                    }
                    ElseBranch::If(e) => eval_const(e, raw_consts, raw_fns, locals, depth + 1),
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            let sv = eval_const(scrutinee, raw_consts, raw_fns, locals, depth + 1)?;
            for arm in arms {
                let mut arm_locals = locals.clone();
                if match_const_pat(
                    &arm.pattern,
                    &sv,
                    raw_consts,
                    raw_fns,
                    &mut arm_locals,
                    depth + 1,
                )? {
                    return eval_const(&arm.body, raw_consts, raw_fns, &arm_locals, depth + 1);
                }
            }
            None
        }
        ExprKind::Call { callee, args, .. } => {
            let ExprKind::Path(p) = &callee.kind else {
                return None;
            };
            if p.segments.len() != 1 {
                return None;
            }
            let f = raw_fns.get(&p.segments[0])?;
            if args.len() != f.sig.params.len() {
                return None;
            }
            let mut call_locals = HashMap::with_capacity(args.len());
            for (param, arg) in f.sig.params.iter().zip(args.iter()) {
                let av = eval_const(&arg.value, raw_consts, raw_fns, locals, depth + 1)?;
                call_locals.insert(param.name.clone(), av);
            }
            eval_const_block(&f.body, raw_consts, raw_fns, &call_locals, depth + 1)
        }
        _ => None,
    }
}

fn expr_needs_const_fold(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Call { .. }
        | ExprKind::Match { .. }
        | ExprKind::If { .. }
        | ExprKind::Block(_) => true,
        ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
            expr_needs_const_fold(inner)
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_needs_const_fold(lhs) || expr_needs_const_fold(rhs)
        }
        _ => false,
    }
}

fn alloc(next_id: &mut u32) -> NodeId {
    let cur = NodeId(*next_id);
    *next_id += 1;
    cur
}

fn const_val_to_expr(cv: &ConstVal, span: Span, next_id: &mut u32) -> Expr {
    let mut id = || {
        let cur = NodeId(*next_id);
        *next_id += 1;
        cur
    };
    match cv {
        ConstVal::Int { value, suffix, neg } => {
            let raw = match suffix {
                Some(s) => format!("{value}{s}"),
                None => value.to_string(),
            };
            let lit = Expr {
                id: alloc(next_id),
                span,
                kind: ExprKind::Literal(Literal::Int {
                    value: *value,
                    suffix: suffix.clone(),
                    raw,
                }),
            };
            if *neg && *value != 0 {
                Expr {
                    id: alloc(next_id),
                    span,
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(lit),
                    },
                }
            } else {
                lit
            }
        }
        ConstVal::Bool(b) => Expr {
            id: alloc(next_id),
            span,
            kind: ExprKind::Literal(Literal::Bool(*b)),
        },
        ConstVal::Char(c) => Expr {
            id: alloc(next_id),
            span,
            kind: ExprKind::Literal(Literal::Char(*c)),
        },
        ConstVal::NoneVariant => Expr {
            id: alloc(next_id),
            span,
            kind: ExprKind::Path(Path {
                segments: vec!["None".to_string()],
                span,
            }),
        },
    }
}

fn pat_needs_lower(pat: &Pattern, consts: &HashMap<String, ConstVal>) -> bool {
    match &pat.kind {
        PatternKind::Int { value, raw, .. } => raw.starts_with('-') && *value != 0,
        PatternKind::Path(p) if p.segments.len() == 1 => {
            matches!(
                consts.get(&p.segments[0]),
                Some(ConstVal::Int { .. } | ConstVal::NoneVariant)
            )
        }
        PatternKind::VariantTuple { patterns, .. } => {
            patterns.iter().any(|sp| pat_needs_lower(sp, consts))
        }
        PatternKind::Tuple(patterns) => patterns.iter().any(|sp| pat_needs_lower(sp, consts)),
        _ => false,
    }
}

fn path_is_const_value(p: &Path, consts: &HashMap<String, ConstVal>) -> bool {
    p.segments.len() == 1 && consts.contains_key(&p.segments[0])
}

fn rewrite_none_consts(pat: &mut Pattern, consts: &HashMap<String, ConstVal>) {
    match &mut pat.kind {
        PatternKind::Path(p) if p.segments.len() == 1 => {
            if matches!(consts.get(&p.segments[0]), Some(ConstVal::NoneVariant)) {
                p.segments[0] = "None".to_string();
            }
        }
        PatternKind::VariantTuple { patterns, .. } | PatternKind::Tuple(patterns) => {
            for sp in patterns {
                rewrite_none_consts(sp, consts);
            }
        }
        _ => {}
    }
}

fn pat_to_cond_and_binds(
    pat: &Pattern,
    scrut_name: &str,
    consts: &HashMap<String, ConstVal>,
    next_id: &mut u32,
) -> Option<(Option<Expr>, Vec<(String, Expr)>)> {
    let mk_scrut = |next_id: &mut u32| Expr {
        id: alloc(next_id),
        span: pat.span,
        kind: ExprKind::Path(Path {
            segments: vec![scrut_name.to_string()],
            span: pat.span,
        }),
    };
    match &pat.kind {
        PatternKind::Wildcard => Some((None, Vec::new())),
        PatternKind::Int { value, suffix, raw } => {
            let neg = raw.starts_with('-') && *value != 0;
            let cv = ConstVal::Int {
                value: *value,
                suffix: suffix.clone(),
                neg,
            };
            let rhs = const_val_to_expr(&cv, pat.span, next_id);
            let lhs = mk_scrut(next_id);
            Some((
                Some(Expr {
                    id: alloc(next_id),
                    span: pat.span,
                    kind: ExprKind::Binary {
                        op: BinOp::Eq,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                }),
                Vec::new(),
            ))
        }
        PatternKind::Bool(b) => {
            let lhs = mk_scrut(next_id);
            let rhs = const_val_to_expr(&ConstVal::Bool(*b), pat.span, next_id);
            Some((
                Some(Expr {
                    id: alloc(next_id),
                    span: pat.span,
                    kind: ExprKind::Binary {
                        op: BinOp::Eq,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                }),
                Vec::new(),
            ))
        }
        PatternKind::Char(c) => {
            let lhs = mk_scrut(next_id);
            let rhs = const_val_to_expr(&ConstVal::Char(*c), pat.span, next_id);
            Some((
                Some(Expr {
                    id: alloc(next_id),
                    span: pat.span,
                    kind: ExprKind::Binary {
                        op: BinOp::Eq,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                }),
                Vec::new(),
            ))
        }
        PatternKind::Path(p) if p.segments.len() == 1 => {
            if let Some(cv) = consts.get(&p.segments[0]) {
                let lhs = mk_scrut(next_id);
                let rhs = const_val_to_expr(cv, pat.span, next_id);
                Some((
                    Some(Expr {
                        id: alloc(next_id),
                        span: pat.span,
                        kind: ExprKind::Binary {
                            op: BinOp::Eq,
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                        },
                    }),
                    Vec::new(),
                ))
            } else {
                let rhs = mk_scrut(next_id);
                Some((None, vec![(p.segments[0].clone(), rhs)]))
            }
        }
        _ => None,
    }
}

fn wrap_binds(body: Expr, binds: Vec<(String, Expr)>, next_id: &mut u32) -> Expr {
    if binds.is_empty() {
        return body;
    }
    let span = body.span;
    let mut id = || {
        let cur = NodeId(*next_id);
        *next_id += 1;
        cur
    };
    let mut stmts = Vec::with_capacity(binds.len());
    for (name, init) in binds {
        stmts.push(Stmt::Tail(TailStmt::Let {
            id: id(),
            span,
            attrs: Vec::new(),
            is_mut: false,
            pattern: Pattern {
                id: id(),
                span,
                kind: PatternKind::Path(Path {
                    segments: vec![name],
                    span,
                }),
            },
            ty: None,
            init,
        }));
    }
    Expr {
        id: id(),
        span,
        kind: ExprKind::Block(Block {
            id: id(),
            span,
            stmts,
            tail: Some(Box::new(TailStmt::Expr(body))),
        }),
    }
}

fn build_if_chain(
    arms: Vec<(Option<Expr>, Vec<(String, Expr)>, Expr)>,
    span: Span,
    next_id: &mut u32,
) -> Option<Expr> {
    let mut iter = arms.into_iter().rev();
    let (last_cond, last_binds, last_body) = iter.next()?;
    let mut cur = wrap_binds(last_body, last_binds, next_id);
    if let Some(cond) = last_cond {
        let id_b = NodeId(*next_id);
        *next_id += 1;
        let id_e = NodeId(*next_id);
        *next_id += 1;
        let id_t = NodeId(*next_id);
        *next_id += 1;
        let id_if = NodeId(*next_id);
        *next_id += 1;
        cur = Expr {
            id: id_if,
            span,
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_block: Block {
                    id: id_t,
                    span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(cur))),
                },
                else_branch: Some(ElseBranch::Block(Block {
                    id: id_b,
                    span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(Expr {
                        id: id_e,
                        span,
                        kind: ExprKind::Tuple(Vec::new()),
                    }))),
                })),
            },
        };
    }
    for (cond_opt, binds, body) in iter {
        let wrapped = wrap_binds(body, binds, next_id);
        let Some(cond) = cond_opt else {
            cur = wrapped;
            continue;
        };
        let id_t = NodeId(*next_id);
        *next_id += 1;
        let id_e = NodeId(*next_id);
        *next_id += 1;
        let id_if = NodeId(*next_id);
        *next_id += 1;
        cur = Expr {
            id: id_if,
            span,
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_block: Block {
                    id: id_t,
                    span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(wrapped))),
                },
                else_branch: Some(ElseBranch::Block(Block {
                    id: id_e,
                    span,
                    stmts: Vec::new(),
                    tail: Some(Box::new(TailStmt::Expr(cur))),
                })),
            },
        };
    }
    Some(cur)
}

fn lower_match_arms_in_place(
    arms: &mut Vec<MatchArm>,
    consts: &HashMap<String, ConstVal>,
    next_id: &mut u32,
) {
    for arm in arms.iter_mut() {
        rewrite_none_consts(&mut arm.pattern, consts);
    }

    // Group consecutive VariantTuple arms with the same constructor path & arity
    // whenever any arm in the group has a negative integer literal subpattern.
    let mut out: Vec<MatchArm> = Vec::with_capacity(arms.len());
    let mut i = 0;
    while i < arms.len() {
        let (path_opt, arity) = match &arms[i].pattern.kind {
            PatternKind::VariantTuple { path, patterns } => {
                (Some(path.segments.clone()), patterns.len())
            }
            _ => (None, 0),
        };
        if let Some(ref segs) = path_opt {
            let mut j = i + 1;
            while j < arms.len() {
                match &arms[j].pattern.kind {
                    PatternKind::VariantTuple { path, patterns }
                        if &path.segments == segs && patterns.len() == arity =>
                    {
                        j += 1;
                    }
                    _ => break,
                }
            }
            let group_has_neg = arms[i..j].iter().any(|a| match &a.pattern.kind {
                PatternKind::VariantTuple { patterns, .. } => patterns.iter().any(|p| {
                    matches!(&p.kind, PatternKind::Int { value, raw, .. } if raw.starts_with('-') && *value != 0)
                        || matches!(&p.kind, PatternKind::Path(pp) if path_is_const_value(pp, consts) && matches!(consts.get(&pp.segments[0]), Some(ConstVal::Int { .. })))
                }),
                _ => false,
            });
            if group_has_neg && j - i >= 1 {
                let span = arms[i].span;
                let mut tmp_names = Vec::with_capacity(arity);
                let mut tmp_pats = Vec::with_capacity(arity);
                for k in 0..arity {
                    let nm = format!("__mv_{}_{}", *next_id, k);
                    let pid = NodeId(*next_id);
                    *next_id += 1;
                    tmp_pats.push(Pattern {
                        id: pid,
                        span,
                        kind: PatternKind::Path(Path {
                            segments: vec![nm.clone()],
                            span,
                        }),
                    });
                    tmp_names.push(nm);
                }
                let mut chain_arms = Vec::with_capacity(j - i);
                let mut ok = true;
                for arm in &arms[i..j] {
                    let PatternKind::VariantTuple { patterns, .. } = &arm.pattern.kind else {
                        ok = false;
                        break;
                    };
                    let mut conds = Vec::new();
                    let mut binds = Vec::new();
                    for (sp, tname) in patterns.iter().zip(tmp_names.iter()) {
                        let Some((c_opt, bs)) = pat_to_cond_and_binds(sp, tname, consts, next_id)
                        else {
                            ok = false;
                            break;
                        };
                        if let Some(c) = c_opt {
                            conds.push(c);
                        }
                        binds.extend(bs);
                    }
                    if !ok {
                        break;
                    }
                    let combined_cond = conds.into_iter().reduce(|acc, c| {
                        let bid = NodeId(*next_id);
                        *next_id += 1;
                        Expr {
                            id: bid,
                            span,
                            kind: ExprKind::Binary {
                                op: BinOp::AndAnd,
                                lhs: Box::new(acc),
                                rhs: Box::new(c),
                            },
                        }
                    });
                    chain_arms.push((combined_cond, binds, arm.body.clone()));
                }
                if ok {
                    if let Some(new_body) = build_if_chain(chain_arms, span, next_id) {
                        let arm_id = NodeId(*next_id);
                        *next_id += 1;
                        let pat_id = NodeId(*next_id);
                        *next_id += 1;
                        out.push(MatchArm {
                            id: arm_id,
                            span,
                            pattern: Pattern {
                                id: pat_id,
                                span,
                                kind: PatternKind::VariantTuple {
                                    path: Path {
                                        segments: segs.clone(),
                                        span,
                                    },
                                    patterns: tmp_pats,
                                },
                            },
                            body: new_body,
                        });
                        i = j;
                        continue;
                    }
                }
            }
        }
        out.push(arms[i].clone());
        i += 1;
    }
    *arms = out;
}

fn lower_expr(expr: &mut Expr, consts: &HashMap<String, ConstVal>, next_id: &mut u32) {
    match &mut expr.kind {
        ExprKind::Match { scrutinee, arms } => {
            lower_expr(scrutinee, consts, next_id);
            for arm in arms.iter_mut() {
                lower_expr(&mut arm.body, consts, next_id);
            }
            for arm in arms.iter_mut() {
                rewrite_none_consts(&mut arm.pattern, consts);
            }
            let has_neg_scalar = arms.iter().any(|a| {
                matches!(
                    &a.pattern.kind,
                    PatternKind::Int { value, raw, .. } if raw.starts_with('-') && *value != 0
                )
            });
            let all_scalar_or_bind = arms.iter().all(|a| {
                matches!(
                    &a.pattern.kind,
                    PatternKind::Wildcard
                        | PatternKind::Int { .. }
                        | PatternKind::Bool(_)
                        | PatternKind::Char(_)
                        | PatternKind::Path(_)
                )
            });
            if has_neg_scalar && all_scalar_or_bind {
                let span = expr.span;
                let sname = format!("__mc_{}", *next_id);
                *next_id += 1;
                let mut chain = Vec::with_capacity(arms.len());
                let mut ok = true;
                for arm in arms.iter() {
                    let Some((c_opt, binds)) =
                        pat_to_cond_and_binds(&arm.pattern, &sname, consts, next_id)
                    else {
                        ok = false;
                        break;
                    };
                    chain.push((c_opt, binds, arm.body.clone()));
                }
                if ok {
                    if let Some(if_expr) = build_if_chain(chain, span, next_id) {
                        let let_id = NodeId(*next_id);
                        *next_id += 1;
                        let pat_id = NodeId(*next_id);
                        *next_id += 1;
                        let blk_id = NodeId(*next_id);
                        *next_id += 1;
                        let init_expr = (**scrutinee).clone();
                        expr.kind = ExprKind::Block(Block {
                            id: blk_id,
                            span,
                            stmts: vec![Stmt::Tail(TailStmt::Let {
                                id: let_id,
                                span,
                                attrs: Vec::new(),
                                is_mut: false,
                                pattern: Pattern {
                                    id: pat_id,
                                    span,
                                    kind: PatternKind::Path(Path {
                                        segments: vec![sname],
                                        span,
                                    }),
                                },
                                ty: None,
                                init: init_expr,
                            })],
                            tail: Some(Box::new(TailStmt::Expr(if_expr))),
                        });
                        return;
                    }
                }
            }
            if arms.iter().any(|a| pat_needs_lower(&a.pattern, consts)) {
                lower_match_arms_in_place(arms, consts, next_id);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => lower_block(b, consts, next_id),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            lower_expr(cond, consts, next_id);
            lower_block(then_block, consts, next_id);
            if let Some(eb) = else_branch {
                lower_else_branch(eb, consts, next_id);
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            lower_expr(lhs, consts, next_id);
            lower_expr(rhs, consts, next_id);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
            lower_expr(inner, consts, next_id);
        }
        ExprKind::Call { callee, args, .. } => {
            lower_expr(callee, consts, next_id);
            for a in args {
                lower_expr(&mut a.value, consts, next_id);
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                lower_expr(e, consts, next_id);
            }
        }
        ExprKind::FieldAccess { target, .. } => lower_expr(target, consts, next_id),
        ExprKind::Index { target, indices } => {
            lower_expr(target, consts, next_id);
            for i in indices {
                lower_expr(i, consts, next_id);
            }
        }
        ExprKind::Closure { body, .. } => lower_expr(body, consts, next_id),
        _ => {}
    }
}

fn lower_else_branch(
    eb: &mut ElseBranch,
    consts: &HashMap<String, ConstVal>,
    next_id: &mut u32,
) {
    match eb {
        ElseBranch::Block(b) => lower_block(b, consts, next_id),
        ElseBranch::If(e) => lower_expr(e, consts, next_id),
    }
}

fn lower_tail(ts: &mut TailStmt, consts: &HashMap<String, ConstVal>, next_id: &mut u32) {
    match ts {
        TailStmt::Let { init, .. } => lower_expr(init, consts, next_id),
        TailStmt::Expr(e) => lower_expr(e, consts, next_id),
        TailStmt::Return { value: Some(e), .. } => lower_expr(e, consts, next_id),
        TailStmt::Assign { lhs, rhs, .. } => {
            lower_expr(lhs, consts, next_id);
            lower_expr(rhs, consts, next_id);
        }
        _ => {}
    }
}

fn lower_block(block: &mut Block, consts: &HashMap<String, ConstVal>, next_id: &mut u32) {
    for st in &mut block.stmts {
        match st {
            Stmt::Tail(ts) => lower_tail(ts, consts, next_id),
            Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
                lower_expr(iter, consts, next_id);
                lower_block(body, consts, next_id);
            }
            Stmt::While { cond, body, .. } => {
                lower_expr(cond, consts, next_id);
                lower_block(body, consts, next_id);
            }
            Stmt::Unsafe { body, .. } | Stmt::ParBlock { body, .. } => {
                lower_block(body, consts, next_id);
            }
        }
    }
    if let Some(t) = &mut block.tail {
        lower_tail(t, consts, next_id);
    }
}

pub fn lower(prog: &mut Program, const_fn_names: &HashSet<String>) {
    let mut raw_consts: HashMap<String, Expr> = HashMap::new();
    let mut raw_fns: HashMap<String, FnDecl> = HashMap::new();
    for item in &prog.items {
        match &item.body {
            ItemBody::Const { name, value, .. } => {
                raw_consts.insert(name.clone(), value.clone());
            }
            ItemBody::Fn(f) if const_fn_names.contains(&f.sig.name) => {
                raw_fns.insert(f.sig.name.clone(), f.clone());
            }
            _ => {}
        }
    }
    let empty_locals = HashMap::new();
    let mut consts: HashMap<String, ConstVal> = HashMap::new();
    for (name, expr) in &raw_consts {
        if let Some(cv) = eval_const(expr, &raw_consts, &raw_fns, &empty_locals, 0) {
            consts.insert(name.clone(), cv);
        }
    }
    let mut next_id: u32 = 1_000_000;
    for item in &mut prog.items {
        match &mut item.body {
            ItemBody::Fn(f) => lower_block(&mut f.body, &consts, &mut next_id),
            ItemBody::InlineMod { items, .. } => {
                for sub in items {
                    if let ItemBody::Fn(f) = &mut sub.body {
                        lower_block(&mut f.body, &consts, &mut next_id);
                    }
                }
            }
            ItemBody::Const { name, value, .. } => {
                if expr_needs_const_fold(value) {
                    if let Some(cv) = consts.get(name) {
                        *value = const_val_to_expr(cv, value.span, &mut next_id);
                        continue;
                    }
                }
                lower_expr(value, &consts, &mut next_id);
            }
            _ => {}
        }
    }
}
