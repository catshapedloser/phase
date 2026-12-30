use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use phase_ast::{
    Arg, BaseType, Block, CastType, ConstDim, ElseBranch, Expr, ExprKind, FnDecl, FnSig, Item,
    ItemBody, Pattern, PatternKind, Program, RefInner, Stmt, TailStmt, TypeExpr,
    TypeParamKind, UsePath,
};
use phase_lexer::{TokenKind, tokenize};
use phase_parser::{library_words_wanted, own_list_source, parse_as_written};

#[derive(Debug, Clone)]
struct ParsedModule {
    path: PathBuf,
    src: String,
    items_by_name: BTreeMap<String, Vec<usize>>,
    type_names: BTreeSet<String>,
    item_spans: Vec<(usize, usize)>,
    item_is_pub: Vec<bool>,
    item_deps: Vec<BTreeSet<String>>,
    uses: Vec<UsePath>,
}

#[derive(Debug, Clone)]
pub struct ResolvedStdSource {
    pub source: String,
    pub std_deps: Vec<PathBuf>,
}

/// `#floats(f32)` is for the program that says it. The library behind it means what it says.
fn end_of_floats(src: &str) -> &'static str {
    if src.contains("#floats(") { "#floats(any)\n" } else { "" }
}

fn has_no_prelude_attr(src: &str) -> bool {
    let Ok(toks) = tokenize(0, src) else {
        return false;
    };
    let mut i = 0usize;
    while i + 4 < toks.len() {
        if toks[i].kind == TokenKind::Hash
            && toks[i + 1].kind == TokenKind::Bang
            && toks[i + 2].kind == TokenKind::LBracket
        {
            if let TokenKind::Ident(ref name) = toks[i + 3].kind {
                if name == "no_prelude" && toks[i + 4].kind == TokenKind::RBracket {
                    return true;
                }
            }
            i += 5;
            continue;
        }
        break;
    }
    false
}

fn item_defined_names(item: &Item) -> Vec<String> {
    match &item.body {
        ItemBody::Const { name, .. }
        | ItemBody::TypeAlias { name, .. }
        | ItemBody::Mod { name }
        | ItemBody::InlineMod { name, .. } => vec![name.clone()],
        ItemBody::Struct(s) => vec![s.name.clone()],
        ItemBody::SoaTable(s) => vec![s.name.clone()],
        ItemBody::Enum(e) => {
            let mut out = vec![e.name.clone()];
            for v in &e.variants {
                out.push(v.name.clone());
            }
            out
        }
        ItemBody::Fn(f) => vec![f.sig.name.clone()],
        ItemBody::QKernel(q) => vec![q.name.clone()],
        ItemBody::Extern(ext) => ext.sigs.iter().map(|s| s.name.clone()).collect(),
        ItemBody::Use(_) => Vec::new(),
    }
}

fn collect_type_idents(ty: &TypeExpr, out: &mut BTreeSet<String>) {
    match &ty.base {
        BaseType::Named { path, type_args } => {
            for seg in &path.segments {
                out.insert(seg.clone());
            }
            for ta in type_args {
                collect_type_idents(ta, out);
            }
        }
        BaseType::QBit => {}
        BaseType::QReg { dim } => collect_const_dim_idents(dim, out),
        BaseType::Tensor { elem, dims } => {
            collect_type_idents(elem, out);
            for d in dims {
                collect_expr_idents(d, out);
            }
        }
        BaseType::Mps { elem, length, chi } => {
            collect_type_idents(elem, out);
            collect_expr_idents(length, out);
            collect_expr_idents(chi, out);
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, len } => {
                collect_type_idents(elem, out);
                if let Some(l) = len {
                    collect_expr_idents(l, out);
                }
            }
            RefInner::Type(t) => collect_type_idents(t, out),
        },
        BaseType::Ptr { inner, .. } => collect_type_idents(inner, out),
        BaseType::Array { elem, len } => {
            collect_type_idents(elem, out);
            collect_expr_idents(len, out);
        }
        BaseType::Unit => {}
        BaseType::Tuple(ts) => {
            for t in ts {
                collect_type_idents(t, out);
            }
        }
        BaseType::Fn { params, ret, .. } => {
            for p in params {
                collect_type_idents(p, out);
            }
            if let Some(r) = ret {
                collect_type_idents(r, out);
            }
        }
    }
}

fn collect_const_dim_idents(dim: &ConstDim, out: &mut BTreeSet<String>) {
    match dim {
        ConstDim::Int { .. } => {}
        ConstDim::Ident { name, .. } => {
            out.insert(name.clone());
        }
        ConstDim::Expr(e) => collect_expr_idents(e, out),
    }
}

fn collect_cast_idents(ct: &CastType, out: &mut BTreeSet<String>) {
    match ct {
        CastType::Path(p) => {
            for seg in &p.segments {
                out.insert(seg.clone());
            }
        }
        CastType::Ptr { inner, .. } => collect_cast_idents(inner, out),
        CastType::Paren(t) => collect_type_idents(t, out),
    }
}

fn collect_pattern_idents(pat: &Pattern, out: &mut BTreeSet<String>) {
    match &pat.kind {
        PatternKind::Path(p) => {
            for seg in &p.segments {
                out.insert(seg.clone());
            }
        }
        PatternKind::VariantTuple { path, patterns } => {
            for seg in &path.segments {
                out.insert(seg.clone());
            }
            for sub in patterns {
                collect_pattern_idents(sub, out);
            }
        }
        PatternKind::Tuple(ps) => {
            for sub in ps {
                collect_pattern_idents(sub, out);
            }
        }
        PatternKind::Wildcard
        | PatternKind::Int { .. }
        | PatternKind::Char(_)
        | PatternKind::Bool(_)
        | PatternKind::Str(_) => {}
    }
}

fn collect_args_idents(args: &[Arg], out: &mut BTreeSet<String>) {
    for a in args {
        collect_expr_idents(&a.value, out);
    }
}

fn collect_block_idents(b: &Block, out: &mut BTreeSet<String>) {
    for s in &b.stmts {
        collect_stmt_idents(s, out);
    }
    if let Some(t) = &b.tail {
        collect_tail_stmt_idents(t, out);
    }
}

fn collect_stmt_idents(s: &Stmt, out: &mut BTreeSet<String>) {
    match s {
        Stmt::Tail(ts) => collect_tail_stmt_idents(ts, out),
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => collect_block_idents(body, out),
        Stmt::ParFor { iter, body, .. } | Stmt::For { iter, body, .. } => {
            collect_expr_idents(iter, out);
            collect_block_idents(body, out);
        }
        Stmt::While { cond, body, .. } => {
            collect_expr_idents(cond, out);
            collect_block_idents(body, out);
        }
    }
}

fn collect_tail_stmt_idents(ts: &TailStmt, out: &mut BTreeSet<String>) {
    match ts {
        TailStmt::Let {
            pattern, ty, init, ..
        } => {
            collect_pattern_idents(pattern, out);
            if let Some(t) = ty {
                collect_type_idents(t, out);
            }
            collect_expr_idents(init, out);
        }
        TailStmt::Assign { lhs, rhs, .. } => {
            collect_expr_idents(lhs, out);
            collect_expr_idents(rhs, out);
        }
        TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
            if let Some(v) = value {
                collect_expr_idents(v, out);
            }
        }
        TailStmt::Continue { .. } => {}
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            collect_expr_idents(cond, out);
        }
        TailStmt::Expr(e) => collect_expr_idents(e, out),
    }
}

fn collect_expr_idents(expr: &Expr, out: &mut BTreeSet<String>) {
    match &expr.kind {
        ExprKind::Literal(_) | ExprKind::Unit => {}
        ExprKind::Path(p) => {
            for seg in &p.segments {
                out.insert(seg.clone());
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                collect_expr_idents(e, out);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => collect_block_idents(b, out),
        ExprKind::Alloc { ty, size, .. } => {
            collect_type_idents(ty, out);
            collect_expr_idents(size, out);
        }
        ExprKind::QRegNew { dim } => collect_const_dim_idents(dim, out),
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            collect_type_idents(elem_ty, out);
            for d in dims {
                collect_expr_idents(d, out);
            }
            collect_args_idents(args, out);
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            collect_type_idents(elem_ty, out);
            collect_expr_idents(length, out);
            collect_expr_idents(chi, out);
            collect_args_idents(args, out);
        }
        ExprKind::TensorContract { terms, .. } => {
            for t in terms {
                out.insert(t.tensor.clone());
            }
        }
        ExprKind::Unary { expr, .. } => collect_expr_idents(expr, out),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            collect_expr_idents(lhs, out);
            collect_expr_idents(rhs, out);
        }
        ExprKind::Cast { expr, ty } => {
            collect_expr_idents(expr, out);
            collect_cast_idents(ty, out);
        }
        ExprKind::FieldAccess { target, .. } => collect_expr_idents(target, out),
        ExprKind::Index { target, indices } => {
            collect_expr_idents(target, out);
            for i in indices {
                collect_expr_idents(i, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_expr_idents(callee, out);
            collect_args_idents(args, out);
        }
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            collect_expr_idents(cond, out);
            collect_block_idents(then_block, out);
            if let Some(eb) = else_branch {
                match eb {
                    ElseBranch::Block(b) => collect_block_idents(b, out),
                    ElseBranch::If(ie) => collect_expr_idents(ie, out),
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_expr_idents(scrutinee, out);
            for arm in arms {
                collect_pattern_idents(&arm.pattern, out);
                collect_expr_idents(&arm.body, out);
            }
        }
        ExprKind::ParReduce {
            init, iter, body, ..
        } => {
            collect_expr_idents(init, out);
            collect_expr_idents(iter, out);
            collect_block_idents(body, out);
        }
        ExprKind::Closure { body, .. } => {
            collect_expr_idents(body, out);
        }
    }
}

fn collect_fn_sig_idents(sig: &FnSig, out: &mut BTreeSet<String>) {
    for tp in &sig.type_params {
        if let TypeParamKind::Type { bound: Some(b), .. } = &tp.kind {
            out.insert(b.clone());
        }
    }
    for p in &sig.params {
        collect_type_idents(&p.ty, out);
    }
    if let Some(r) = &sig.ret_type {
        collect_type_idents(r, out);
    }
}

fn collect_item_idents(item: &Item, out: &mut BTreeSet<String>) {
    match &item.body {
        ItemBody::Mod { .. } | ItemBody::Use(_) => {}
        ItemBody::InlineMod { items, .. } => {
            for inner in items {
                collect_item_idents(inner, out);
            }
        }
        ItemBody::Const { ty, value, .. } => {
            collect_type_idents(ty, out);
            collect_expr_idents(value, out);
        }
        ItemBody::TypeAlias { ty, .. } => collect_type_idents(ty, out),
        ItemBody::Struct(s) => {
            for f in &s.fields {
                collect_type_idents(&f.ty, out);
            }
        }
        ItemBody::SoaTable(s) => {
            for f in &s.fields {
                collect_type_idents(&f.ty, out);
            }
        }
        ItemBody::Enum(e) => {
            for v in &e.variants {
                for t in &v.payload {
                    collect_type_idents(t, out);
                }
            }
        }
        ItemBody::Fn(FnDecl {
            sig,
            contracts,
            body,
        }) => {
            collect_fn_sig_idents(sig, out);
            for c in contracts {
                collect_expr_idents(&c.expr, out);
            }
            collect_block_idents(body, out);
        }
        ItemBody::QKernel(q) => {
            for p in &q.params {
                collect_type_idents(&p.ty, out);
            }
            if let Some(r) = &q.ret_type {
                collect_type_idents(r, out);
            }
            for c in &q.contracts {
                collect_expr_idents(&c.expr, out);
            }
            collect_block_idents(&q.body, out);
        }
        ItemBody::Extern(ext) => {
            for s in &ext.sigs {
                collect_fn_sig_idents(s, out);
            }
        }
    }
}

fn collect_called_and_type_idents_block(
    b: &Block,
    bound: &mut HashSet<String>,
    called: &mut BTreeSet<String>,
    types: &mut BTreeSet<String>,
    methods: &mut BTreeSet<String>,
) {
    let mut added = Vec::new();
    for s in &b.stmts {
        collect_called_and_type_idents_stmt(s, bound, &mut added, called, types, methods);
    }
    if let Some(t) = &b.tail {
        collect_called_and_type_idents_tail(t, bound, &mut added, called, types, methods);
    }
    for n in added {
        bound.remove(&n);
    }
}

fn collect_pattern_bound(pat: &Pattern, bound: &mut HashSet<String>, added: &mut Vec<String>) {
    match &pat.kind {
        PatternKind::Path(p) if p.segments.len() == 1 => {
            if bound.insert(p.segments[0].clone()) {
                added.push(p.segments[0].clone());
            }
        }
        PatternKind::VariantTuple { patterns, .. } | PatternKind::Tuple(patterns) => {
            for sub in patterns {
                collect_pattern_bound(sub, bound, added);
            }
        }
        _ => {}
    }
}

fn collect_called_and_type_idents_stmt(
    s: &Stmt,
    bound: &mut HashSet<String>,
    added: &mut Vec<String>,
    called: &mut BTreeSet<String>,
    types: &mut BTreeSet<String>,
    methods: &mut BTreeSet<String>,
) {
    match s {
        Stmt::Tail(ts) => {
            collect_called_and_type_idents_tail(ts, bound, added, called, types, methods)
        }
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
            collect_called_and_type_idents_block(body, bound, called, types, methods);
        }
        Stmt::ParFor { var, iter, body, .. } | Stmt::For { var, iter, body, .. } => {
            collect_called_and_type_idents_expr(iter, bound, called, types, methods);
            let ins = bound.insert(var.clone());
            collect_called_and_type_idents_block(body, bound, called, types, methods);
            if ins {
                bound.remove(var);
            }
        }
        Stmt::While { cond, body, .. } => {
            collect_called_and_type_idents_expr(cond, bound, called, types, methods);
            collect_called_and_type_idents_block(body, bound, called, types, methods);
        }
    }
}

fn collect_called_and_type_idents_tail(
    ts: &TailStmt,
    bound: &mut HashSet<String>,
    added: &mut Vec<String>,
    called: &mut BTreeSet<String>,
    types: &mut BTreeSet<String>,
    methods: &mut BTreeSet<String>,
) {
    match ts {
        TailStmt::Let {
            pattern, ty, init, ..
        } => {
            if let Some(t) = ty {
                collect_type_idents(t, types);
            }
            collect_called_and_type_idents_expr(init, bound, called, types, methods);
            collect_pattern_bound(pattern, bound, added);
        }
        TailStmt::Assign { lhs, rhs, .. } => {
            collect_called_and_type_idents_expr(lhs, bound, called, types, methods);
            collect_called_and_type_idents_expr(rhs, bound, called, types, methods);
        }
        TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
            if let Some(v) = value {
                collect_called_and_type_idents_expr(v, bound, called, types, methods);
            }
        }
        TailStmt::Continue { .. } => {}
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            collect_called_and_type_idents_expr(cond, bound, called, types, methods);
        }
        TailStmt::Expr(e) => collect_called_and_type_idents_expr(e, bound, called, types, methods),
    }
}

fn collect_called_and_type_idents_expr(
    expr: &Expr,
    bound: &mut HashSet<String>,
    called: &mut BTreeSet<String>,
    types: &mut BTreeSet<String>,
    methods: &mut BTreeSet<String>,
) {
    match &expr.kind {
        ExprKind::Literal(_) | ExprKind::Unit => {}
        ExprKind::Path(p) => {
            if p.segments.len() == 1 {
                if !bound.contains(&p.segments[0]) {
                    types.insert(p.segments[0].clone());
                }
            } else {
                for seg in &p.segments {
                    types.insert(seg.clone());
                }
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                collect_called_and_type_idents_expr(e, bound, called, types, methods);
            }
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            collect_called_and_type_idents_block(b, bound, called, types, methods);
        }
        ExprKind::Alloc { ty, size, .. } => {
            collect_type_idents(ty, types);
            collect_called_and_type_idents_expr(size, bound, called, types, methods);
        }
        ExprKind::QRegNew { dim } => collect_const_dim_idents(dim, types),
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            collect_type_idents(elem_ty, types);
            for d in dims {
                collect_called_and_type_idents_expr(d, bound, called, types, methods);
            }
            for a in args {
                collect_called_and_type_idents_expr(&a.value, bound, called, types, methods);
            }
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            collect_type_idents(elem_ty, types);
            collect_called_and_type_idents_expr(length, bound, called, types, methods);
            collect_called_and_type_idents_expr(chi, bound, called, types, methods);
            for a in args {
                collect_called_and_type_idents_expr(&a.value, bound, called, types, methods);
            }
        }
        ExprKind::TensorContract { terms, .. } => {
            for t in terms {
                if !bound.contains(&t.tensor) {
                    types.insert(t.tensor.clone());
                }
            }
        }
        ExprKind::Unary { expr, .. } => {
            collect_called_and_type_idents_expr(expr, bound, called, types, methods);
        }
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            collect_called_and_type_idents_expr(lhs, bound, called, types, methods);
            collect_called_and_type_idents_expr(rhs, bound, called, types, methods);
        }
        ExprKind::Cast { expr, ty } => {
            collect_called_and_type_idents_expr(expr, bound, called, types, methods);
            collect_cast_idents(ty, types);
        }
        ExprKind::FieldAccess { target, .. } => {
            collect_called_and_type_idents_expr(target, bound, called, types, methods);
        }
        ExprKind::Index { target, indices } => {
            methods.insert("index".to_string());
            if indices.len() == 1 && matches!(indices[0].kind, ExprKind::Range { .. }) {
                methods.insert("slice".to_string());
            }
            collect_called_and_type_idents_expr(target, bound, called, types, methods);
            for i in indices {
                collect_called_and_type_idents_expr(i, bound, called, types, methods);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Path(p) = &callee.kind {
                if let Some(first) = p.segments.first() {
                    if !bound.contains(first) {
                        called.insert(first.clone());
                    }
                }
                for seg in &p.segments {
                    called.insert(seg.clone());
                }
            } else {
                if let ExprKind::FieldAccess { field, .. } = &callee.kind {
                    methods.insert(field.clone());
                }
                collect_called_and_type_idents_expr(callee, bound, called, types, methods);
            }
            for a in args {
                collect_called_and_type_idents_expr(&a.value, bound, called, types, methods);
            }
        }
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            collect_called_and_type_idents_expr(cond, bound, called, types, methods);
            collect_called_and_type_idents_block(then_block, bound, called, types, methods);
            if let Some(eb) = else_branch {
                match eb {
                    ElseBranch::Block(b) => {
                        collect_called_and_type_idents_block(b, bound, called, types, methods);
                    }
                    ElseBranch::If(ie) => {
                        collect_called_and_type_idents_expr(ie, bound, called, types, methods);
                    }
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_called_and_type_idents_expr(scrutinee, bound, called, types, methods);
            for arm in arms {
                let mut added = Vec::new();
                collect_pattern_bound(&arm.pattern, bound, &mut added);
                collect_called_and_type_idents_expr(&arm.body, bound, called, types, methods);
                for n in added {
                    bound.remove(&n);
                }
            }
        }
        ExprKind::ParReduce {
            var,
            init,
            iter,
            body,
            ..
        } => {
            collect_called_and_type_idents_expr(init, bound, called, types, methods);
            collect_called_and_type_idents_expr(iter, bound, called, types, methods);
            let ins = bound.insert(var.clone());
            collect_called_and_type_idents_block(body, bound, called, types, methods);
            if ins {
                bound.remove(var);
            }
        }
        ExprKind::Closure { params, body, .. } => {
            let mut added = Vec::new();
            for p in params {
                if bound.insert(p.name.clone()) {
                    added.push(p.name.clone());
                }
            }
            collect_called_and_type_idents_expr(body, bound, called, types, methods);
            for n in added {
                bound.remove(&n);
            }
        }
    }
}

fn collect_program_prelude_refs(prog: &Program) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut called = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut methods = BTreeSet::new();
    for item in &prog.items {
        match &item.body {
            ItemBody::Fn(FnDecl {
                sig,
                contracts,
                body,
            }) => {
                collect_fn_sig_idents(sig, &mut types);
                let mut bound = HashSet::new();
                for p in &sig.params {
                    bound.insert(p.name.clone());
                }
                for c in contracts {
                    collect_called_and_type_idents_expr(
                        &c.expr,
                        &mut bound,
                        &mut called,
                        &mut types,
                        &mut methods,
                    );
                }
                collect_called_and_type_idents_block(
                    body,
                    &mut bound,
                    &mut called,
                    &mut types,
                    &mut methods,
                );
            }
            ItemBody::QKernel(q) => {
                let mut bound = HashSet::new();
                for p in &q.params {
                    collect_type_idents(&p.ty, &mut types);
                    bound.insert(p.name.clone());
                }
                if let Some(r) = &q.ret_type {
                    collect_type_idents(r, &mut types);
                }
                for c in &q.contracts {
                    collect_called_and_type_idents_expr(
                        &c.expr,
                        &mut bound,
                        &mut called,
                        &mut types,
                        &mut methods,
                    );
                }
                collect_called_and_type_idents_block(
                    &q.body,
                    &mut bound,
                    &mut called,
                    &mut types,
                    &mut methods,
                );
            }
            _ => collect_item_idents(item, &mut types),
        }
    }
    called.extend(types);
    (called, methods)
}

fn is_valid_std_dir(p: &Path) -> bool {
    if !p.is_dir() {
        return false;
    }
    p.join("prelude.ph").is_file() || p.join("text.ph").is_file()
}

pub fn find_std_dir(file_path: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if let Ok(env_dir) = std::env::var("PHASE_STD_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_valid_std_dir(&p) {
                return Ok(Some(p));
            }
            return Err(format!(
                "PHASE_STD_DIR `{}` does not contain Phase stdlib modules (missing `prelude.ph`)",
                p.display()
            ));
        }
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(fp) = file_path {
        let abs = if fp.is_absolute() {
            fp.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(fp)
        } else {
            fp.to_path_buf()
        };
        if let Some(parent) = abs.parent() {
            roots.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            roots.push(parent.to_path_buf());
        }
    }

    for root in roots {
        let mut cur = Some(root.as_path());
        let mut depth = 0usize;
        while let Some(dir) = cur {
            let cand = dir.join("std");
            if is_valid_std_dir(&cand) {
                return Ok(Some(cand));
            }
            if depth >= 10 {
                break;
            }
            depth += 1;
            cur = dir.parent();
        }
    }

    let manifest_std = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../std");
    if is_valid_std_dir(&manifest_std) {
        return Ok(Some(manifest_std));
    }

    if let Ok(home) = std::env::var("HOME") {
        let share_std = PathBuf::from(home).join(".local/share/phase/std");
        if is_valid_std_dir(&share_std) {
            return Ok(Some(share_std));
        }
    }

    Ok(None)
}

fn std_module_file_path(std_dir: &Path, mod_name: &str) -> Result<PathBuf, String> {
    let segs: Vec<&str> = mod_name.split("::").collect();
    if segs.is_empty() {
        return Err("empty stdlib module path".to_string());
    }
    let mut path = std_dir.to_path_buf();
    for (i, seg) in segs.iter().enumerate() {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
        {
            return Err(format!("invalid stdlib module path `std::{mod_name}`"));
        }
        if i + 1 == segs.len() {
            path.push(format!("{seg}.ph"));
        } else {
            path.push(seg);
        }
    }
    Ok(path)
}

fn collect_ph_files_in_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_ph_files_in_dir(&path, out);
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("ph") {
            out.push(path);
        }
    }
}

/// Collect all `.ph` files under the resolved `std/` directory (including nested modules such as
/// `std/core/rt.ph`) in deterministic sorted order for watch-mode change detection.
pub fn collect_std_dir_ph_files(file_path: Option<&Path>) -> Vec<PathBuf> {
    let Ok(Some(std_dir)) = find_std_dir(file_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_ph_files_in_dir(&std_dir, &mut out);
    out
}

fn load_std_module(
    std_dir: &Path,
    mod_name: &str,
    cache: &mut HashMap<String, ParsedModule>,
) -> Result<(), String> {
    if cache.contains_key(mod_name) {
        return Ok(());
    }
    let path = std_module_file_path(std_dir, mod_name)?;
    if !path.is_file() {
        return Err(format!(
            "cannot find stdlib module `std::{mod_name}` (expected `{}`)",
            path.display()
        ));
    }
    let src = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read stdlib module `{}`: {e}", path.display()))?;
    let toks = tokenize(0, &src)
        .map_err(|e| format!("lex error in stdlib module `{}`: {e}", path.display()))?;
    let prog = parse_as_written(&toks).map_err(|diags| {
        let msg = diags
            .into_iter()
            .map(|d| d.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        format!("parse error in stdlib module `{}`:\n{msg}", path.display())
    })?;

    let mut items_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut type_names: BTreeSet<String> = BTreeSet::new();
    let mut item_spans = Vec::with_capacity(prog.items.len());
    let mut item_is_pub = Vec::with_capacity(prog.items.len());
    let mut item_deps = Vec::with_capacity(prog.items.len());
    let mut uses = Vec::new();

    for (idx, item) in prog.items.iter().enumerate() {
        let s = item.span.start as usize;
        let e = item.span.end as usize;
        item_spans.push((s.min(src.len()), e.min(src.len())));
        item_is_pub.push(item.is_pub);
        let mut deps = BTreeSet::new();
        collect_item_idents(item, &mut deps);
        item_deps.push(deps);
        if let ItemBody::Use(up) = &item.body {
            uses.push(up.clone());
        } else {
            match &item.body {
                ItemBody::Struct(s) => {
                    type_names.insert(s.name.clone());
                }
                ItemBody::Enum(e) => {
                    type_names.insert(e.name.clone());
                }
                ItemBody::SoaTable(s) => {
                    type_names.insert(s.name.clone());
                }
                _ => {}
            }
            for name in item_defined_names(item) {
                items_by_name.entry(name).or_default().push(idx);
            }
        }
    }

    cache.insert(
        mod_name.to_string(),
        ParsedModule {
            path,
            src,
            items_by_name,
            type_names,
            item_spans,
            item_is_pub,
            item_deps,
            uses,
        },
    );
    Ok(())
}

fn is_std_use(up: &UsePath) -> bool {
    let segs = &up.path.segments;
    segs.first().map(String::as_str) == Some("std") && segs.len() >= 2
}

fn resolve_std_use(std_dir: &Path, up: &UsePath) -> Option<(String, Option<Vec<String>>)> {
    let segs = &up.path.segments;
    if !is_std_use(up) {
        return None;
    }
    if let Some(group) = &up.group {
        let mod_name = segs[1..].join("::");
        return Some((mod_name, Some(group.clone())));
    }
    if segs.len() == 2 {
        return Some((segs[1].clone(), None));
    }
    let full_mod = segs[1..].join("::");
    if std_module_file_path(std_dir, &full_mod)
        .map(|p| p.is_file())
        .unwrap_or(false)
    {
        return Some((full_mod, None));
    }
    let parent_mod = segs[1..segs.len() - 1].join("::");
    let item_name = segs[segs.len() - 1].clone();
    Some((parent_mod, Some(vec![item_name])))
}

/// Resolve `use std::...` imports and auto-prelude (`std/prelude.ph`) for a Phase source string.
///
/// Key invariants:
/// - Preserves original user source bytes at `0..src.len()` untouched so all diagnostics and
///   fix-it edit byte spans remain exact.
/// - Respects `#![no_prelude]` opt-out.
/// - Zero shadowing breakage: never injects a prelude symbol that the user defined or explicitly
///   imported from another `std::` module.
/// - Tree-shakes stdlib items so only transitively referenced definitions are appended.
pub fn resolve_std_source(file_path: Option<&Path>, src: &str) -> Result<String, String> {
    resolve_std_source_with_deps(file_path, src).map(|r| r.source)
}

/// Same as [`resolve_std_source`], also returning the sorted list of `std/*.ph` files consulted
/// on disk so incremental caches (`phasec watch`) can invalidate when any imported stdlib file
/// changes.
pub fn resolve_std_source_with_deps(
    file_path: Option<&Path>,
    src: &str,
) -> Result<ResolvedStdSource, String> {
    // `[]` that grows, `xs[i] = v` and `map()` with 2.5 in it use library words nobody typed
    // (see settle.rs in the parser). Which ones shows once the rest of the library is there.
    let mut wanted = BTreeSet::new();
    loop {
        // A list of the program's own structs is written for this program, right after it.
        let own = tokenize(0, src).map(|t| own_list_source(&t, &wanted)).unwrap_or_default();
        let with_own = if own.is_empty() { src.to_string() } else { format!("{src}\n\n{}{own}", end_of_floats(src)) };
        let resolved = resolve_with(file_path, &with_own, &wanted)?;
        let more = tokenize(0, &resolved.source).map(|t| library_words_wanted(&t)).unwrap_or_default();
        if more.is_subset(&wanted) {
            return Ok(resolved);
        }
        wanted.extend(more);
    }
}

fn resolve_with(file_path: Option<&Path>, src: &str, wanted: &BTreeSet<String>) -> Result<ResolvedStdSource, String> {
    let no_prelude = has_no_prelude_attr(src);
    let Ok(toks) = tokenize(0, src) else {
        return Ok(ResolvedStdSource {
            source: src.to_string(),
            std_deps: Vec::new(),
        });
    };
    let Ok(prog) = parse_as_written(&toks) else {
        return Ok(ResolvedStdSource {
            source: src.to_string(),
            std_deps: Vec::new(),
        });
    };

    let mut user_defs: HashSet<String> = HashSet::new();
    let mut explicit_std_uses: Vec<UsePath> = Vec::new();

    for item in &prog.items {
        if let ItemBody::Use(up) = &item.body {
            if is_std_use(up) {
                explicit_std_uses.push(up.clone());
            }
        } else {
            for name in item_defined_names(item) {
                user_defs.insert(name);
            }
        }
    }

    if no_prelude && explicit_std_uses.is_empty() {
        return Ok(ResolvedStdSource {
            source: src.to_string(),
            std_deps: Vec::new(),
        });
    }

    let std_dir = match find_std_dir(file_path)? {
        Some(d) => d,
        None => {
            if !explicit_std_uses.is_empty() {
                return Err(
                    "cannot locate Phase `std/` directory (set `PHASE_STD_DIR` or run from a Phase workspace containing `std/`)"
                        .to_string(),
                );
            }
            return Ok(ResolvedStdSource {
                source: src.to_string(),
                std_deps: Vec::new(),
            });
        }
    };

    let (mut referenced, called_methods) = collect_program_prelude_refs(&prog);
    referenced.extend(wanted.iter().cloned());
    let mut cache: HashMap<String, ParsedModule> = HashMap::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut explicitly_imported_names: HashSet<String> = HashSet::new();
    let mut prelude_method_candidates: Vec<(String, String, String, String, usize)> = Vec::new();

    // 1. Explicit `use std::...` imports take priority.
    for up in &explicit_std_uses {
        let Some((mod_name, items_opt)) = resolve_std_use(&std_dir, up) else {
            continue;
        };
        load_std_module(&std_dir, &mod_name, &mut cache)?;
        match items_opt {
            Some(names) => {
                let mod_uses = cache[&mod_name].uses.clone();
                for name in names {
                    if let Some(idxs) = cache[&mod_name].items_by_name.get(&name).cloned() {
                        explicitly_imported_names.insert(name.clone());
                        for idx in idxs {
                            queue.push_back((mod_name.clone(), idx));
                        }
                    } else {
                        // Also allow re-exports inside std module via its `use std::...`.
                        let mut found_reexport = false;
                        for u in &mod_uses {
                            if let Some((rmod, Some(rnames))) = resolve_std_use(&std_dir, u) {
                                if rnames.iter().any(|rn| rn == &name) {
                                    load_std_module(&std_dir, &rmod, &mut cache)?;
                                    if let Some(idxs) = cache[&rmod].items_by_name.get(&name).cloned() {
                                        explicitly_imported_names.insert(name.clone());
                                        for idx in idxs {
                                            queue.push_back((rmod.clone(), idx));
                                        }
                                        found_reexport = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if !found_reexport {
                            let is_builtin_io = mod_name == "io"
                                && matches!(
                                    name.as_str(),
                                    "print_i64"
                                        | "print_f64"
                                        | "print_f32"
                                        | "print_bool"
                                        | "print_str"
                                        | "eprint_i64"
                                        | "eprint_f64"
                                        | "eprint_str"
                                );
                            if is_builtin_io {
                                explicitly_imported_names.insert(name);
                                continue;
                            }
                            let rel_path = mod_name.replace("::", "/");
                            return Err(format!(
                                "item `{name}` not found in `std::{mod_name}` (`std/{rel_path}.ph`)"
                            ));
                        }
                    }
                }
            }
            None => {
                // Module-level `use std::mod;`: pull referenced pub items not shadowed by user.
                let m = &cache[&mod_name];
                for (name, idxs) in &m.items_by_name {
                    if referenced.contains(name) && !user_defs.contains(name) {
                        for &idx in idxs {
                            if m.item_is_pub[idx] {
                                explicitly_imported_names.insert(name.clone());
                                queue.push_back((mod_name.clone(), idx));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Auto-prelude (`std/prelude.ph`) unless opted out via `#![no_prelude]`.
    if !no_prelude && std_dir.join("prelude.ph").is_file() {
        load_std_module(&std_dir, "prelude", &mut cache)?;
        let prelude_exports: Vec<(String, String, usize)> = {
            let pm = &cache["prelude"];
            let mut exports = Vec::new();
            for (name, idxs) in &pm.items_by_name {
                for &idx in idxs {
                    if pm.item_is_pub[idx] {
                        exports.push((name.clone(), "prelude".to_string(), idx));
                    }
                }
            }
            exports
        };
        let prelude_uses: Vec<UsePath> = cache["prelude"].uses.clone();

        for (name, mod_name, idx) in prelude_exports {
            if !name.starts_with("__") {
                if let Some((prefix, meth)) = name.split_once("__") {
                    if called_methods.contains(meth) || referenced.contains(meth) {
                        prelude_method_candidates.push((
                            prefix.to_string(),
                            meth.to_string(),
                            name.clone(),
                            mod_name.clone(),
                            idx,
                        ));
                    }
                }
            }
            // `s.trim()` may run the plain function `trim(s)`.
            if (referenced.contains(&name) || called_methods.contains(&name))
                && !user_defs.contains(&name)
                && !explicitly_imported_names.contains(&name)
            {
                queue.push_back((mod_name, idx));
            }
        }
        for u in &prelude_uses {
            if let Some((rmod, Some(rnames))) = resolve_std_use(&std_dir, u) {
                for rname in rnames {
                    let is_meth_hit = !rname.starts_with("__")
                        && rname
                            .split_once("__")
                            .is_some_and(|(_, m)| called_methods.contains(m) || referenced.contains(m));
                    let is_called = referenced.contains(&rname) || called_methods.contains(&rname);
                    if (is_called || is_meth_hit)
                        && !user_defs.contains(&rname)
                        && !explicitly_imported_names.contains(&rname)
                    {
                        load_std_module(&std_dir, &rmod, &mut cache)?;
                        if let Some(idxs) = cache[&rmod].items_by_name.get(&rname) {
                            for &idx in idxs {
                                if is_called {
                                    queue.push_back((rmod.clone(), idx));
                                } else if let Some((prefix, meth)) = rname.split_once("__") {
                                    prelude_method_candidates.push((
                                        prefix.to_string(),
                                        meth.to_string(),
                                        rname.clone(),
                                        rmod.clone(),
                                        idx,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Transitive closure within stdlib modules (with fixed-point inherent method resolution).
    let mut included: Vec<(String, usize)> = Vec::new();
    let mut visited: HashSet<(String, usize)> = HashSet::new();
    let mut emitted_names: HashSet<String> = user_defs.clone();

    loop {
        while let Some((mod_name, idx)) = queue.pop_front() {
        if !visited.insert((mod_name.clone(), idx)) {
            continue;
        }
        // Check symbol collision with already-emitted items (or user defs).
        let (deps, uses, own_names) = {
            let m = &cache[&mod_name];
            let mut own = Vec::new();
            for (n, idxs) in &m.items_by_name {
                if idxs.contains(&idx) {
                    own.push(n.clone());
                }
            }
            (m.item_deps[idx].clone(), m.uses.clone(), own)
        };
        if !own_names.is_empty() && own_names.iter().all(|n| emitted_names.contains(n)) {
            continue;
        }
        for n in &own_names {
            emitted_names.insert(n.clone());
        }
        included.push((mod_name.clone(), idx));

        // Same-module dependencies first, plus inherent `Type__*` impl methods
        // for any Struct/Enum/SoaTable emitted by this item.
        let same_mod_hits: Vec<usize> = {
            let m = &cache[&mod_name];
            let mut hits = Vec::new();
            for dep in &deps {
                if let Some(idxs) = m.items_by_name.get(dep) {
                    hits.extend(idxs.iter().copied());
                }
            }
            for n in &own_names {
                if m.type_names.contains(n) {
                    let prefix = format!("{n}__");
                    for (sym, idxs) in &m.items_by_name {
                        if sym.starts_with(&prefix) {
                            hits.extend(idxs.iter().copied());
                        }
                    }
                }
            }
            hits
        };
        for h in same_mod_hits {
            if !visited.contains(&(mod_name.clone(), h)) {
                queue.push_back((mod_name.clone(), h));
            }
        }

        // Cross-module `use std::...` dependencies inside stdlib module.
        for u in &uses {
            if let Some((rmod, items_opt)) = resolve_std_use(&std_dir, u) {
                let candidate_deps: Vec<String> = match items_opt {
                    Some(names) => names
                        .into_iter()
                        .filter(|n| deps.contains(n))
                        .collect(),
                    None => deps.iter().cloned().collect(),
                };
                if candidate_deps.is_empty() {
                    continue;
                }
                load_std_module(&std_dir, &rmod, &mut cache)?;
                let rm = &cache[&rmod];
                for dep in candidate_deps {
                    if let Some(idxs) = rm.items_by_name.get(&dep) {
                        for &h in idxs {
                            if !visited.contains(&(rmod.clone(), h)) {
                                queue.push_back((rmod.clone(), h));
                            }
                        }
                    }
                }
            }
        }
        }

        // Fixed-point: pull any prelude inherent methods `Type__method` / `Type__index`
        // whose receiver type `Type` is emitted (or is a built-in Bytes/Ints/Floats/Strs/Bools receiver)
        // and whose method name was called.
        let mut pushed_method = false;
        for (prefix, _meth, full_name, mod_name, idx) in &prelude_method_candidates {
            let recv_live = emitted_names.contains(prefix)
                || matches!(prefix.as_str(), "Bytes" | "Ints" | "Floats" | "Strs" | "Bools");
            if recv_live
                && !emitted_names.contains(full_name)
                && !user_defs.contains(full_name)
                && !explicitly_imported_names.contains(full_name)
                && !visited.contains(&(mod_name.clone(), *idx))
            {
                queue.push_back((mod_name.clone(), *idx));
                pushed_method = true;
            }
        }
        if !pushed_method {
            break;
        }
    }

    let std_deps: Vec<PathBuf> = cache
        .values()
        .map(|m| m.path.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if included.is_empty() {
        return Ok(ResolvedStdSource {
            source: src.to_string(),
            std_deps,
        });
    }

    let mut out = String::with_capacity(src.len() + included.len() * 256);
    out.push_str(src);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n// --- phase stdlib (auto-resolved) ---\n");
    out.push_str(end_of_floats(src));
    for (mod_name, idx) in included {
        let m = &cache[&mod_name];
        let (s, e) = m.item_spans[idx];
        if s < e && e <= m.src.len() {
            out.push_str(&m.src[s..e]);
            out.push('\n');
        }
    }
    Ok(ResolvedStdSource {
        source: out,
        std_deps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_std_workspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let std_dir = tmp.path().join("std");
        fs::create_dir_all(std_dir.join("core")).expect("mkdir std/core");
        fs::create_dir_all(std_dir.join("deep/sub")).expect("mkdir std/deep/sub");
        fs::write(
            std_dir.join("prelude.ph"),
            "pub fn prelude_id(x: i64) -> i64 { x }\n",
        )
        .expect("write prelude.ph");
        fs::write(
            std_dir.join("core/rt.ph"),
            "pub const RT_BASE: i64 = 40\npub fn rt_add(x: i64) -> i64 { x + RT_BASE }\npub fn rt_is_even(x: i64) -> bool { (x & 1) == 0 }\n",
        )
        .expect("write core/rt.ph");
        fs::write(
            std_dir.join("deep/sub/math.ph"),
            "use std::core::rt::{rt_add};\npub fn deep_add(x: i64) -> i64 { rt_add(x) + 2 }\n",
        )
        .expect("write deep/sub/math.ph");
        let app_file = tmp.path().join("app.ph");
        (tmp, std_dir, app_file)
    }

    #[test]
    fn resolves_nested_std_group_single_and_module_imports() {
        let (_tmp, std_dir, app_file) = make_temp_std_workspace();

        // 1. Group import: `use std::core::rt::{rt_add, rt_is_even};`
        let src_group = "use std::core::rt::{rt_add, rt_is_even};\npub fn main() -> i64 { if rt_is_even(2) { rt_add(2) } else { 0 } }\n";
        let res_group = resolve_std_source_with_deps(Some(&app_file), src_group).expect("group");
        assert!(res_group.source.contains("pub fn rt_add"));
        assert!(res_group.source.contains("pub const RT_BASE"));
        assert!(res_group.source.contains("pub fn rt_is_even"));
        assert!(res_group.std_deps.contains(&std_dir.join("core/rt.ph")));

        // 2. Single-item nested import: `use std::core::rt::rt_add;`
        let src_single = "use std::core::rt::rt_add;\npub fn main() -> i64 { rt_add(1) }\n";
        let res_single = resolve_std_source_with_deps(Some(&app_file), src_single).expect("single");
        assert!(res_single.source.contains("pub fn rt_add"));
        assert!(res_single.source.contains("pub const RT_BASE"));
        assert!(!res_single.source.contains("pub fn rt_is_even"));
        assert!(res_single.std_deps.contains(&std_dir.join("core/rt.ph")));

        // 3. Module-level nested import: `use std::core::rt;`
        let src_mod = "use std::core::rt;\npub fn main() -> i64 { rt_add(5) }\n";
        let res_mod = resolve_std_source_with_deps(Some(&app_file), src_mod).expect("mod");
        assert!(res_mod.source.contains("pub fn rt_add"));
        assert!(res_mod.source.contains("pub const RT_BASE"));
        assert!(!res_mod.source.contains("pub fn rt_is_even"));
        assert!(res_mod.std_deps.contains(&std_dir.join("core/rt.ph")));

        // 4. Multi-level nested import with transitive nested std dep: `use std::deep::sub::math::{deep_add};`
        let src_deep = "use std::deep::sub::math::{deep_add};\npub fn main() -> i64 { deep_add(1) }\n";
        let res_deep = resolve_std_source_with_deps(Some(&app_file), src_deep).expect("deep");
        assert!(res_deep.source.contains("pub fn deep_add"));
        assert!(res_deep.source.contains("pub fn rt_add"));
        assert!(res_deep.source.contains("pub const RT_BASE"));
        assert!(res_deep.std_deps.contains(&std_dir.join("deep/sub/math.ph")));
        assert!(res_deep.std_deps.contains(&std_dir.join("core/rt.ph")));
    }

    #[test]
    fn nested_std_missing_module_and_item_report_clean_errors() {
        let (_tmp, _std_dir, app_file) = make_temp_std_workspace();

        let err_item = resolve_std_source(
            Some(&app_file),
            "use std::core::rt::{does_not_exist};\npub fn main() -> i64 { 0 }\n",
        )
        .expect_err("missing item should fail");
        assert!(
            err_item.contains("std::core::rt") && err_item.contains("std/core/rt.ph"),
            "unexpected error: {err_item}"
        );

        let err_mod = resolve_std_source(
            Some(&app_file),
            "use std::core::missing::{foo};\npub fn main() -> i64 { 0 }\n",
        )
        .expect_err("missing module should fail");
        assert!(
            err_mod.contains("std::core::missing"),
            "unexpected error: {err_mod}"
        );
    }

    #[test]
    fn resolves_real_workspace_std_core_rt() {
        let manifest_app = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/dummy.ph");
        let src = "use std::core::rt::{checked_add_usize, is_pow2_usize};\npub fn main() -> i64 { if is_pow2_usize(8usize) { let r = checked_add_usize(1usize, 2usize); r.val as i64 } else { 0 } }\n";
        let res = resolve_std_source_with_deps(Some(&manifest_app), src).expect("real std/core/rt");
        assert!(res.source.contains("pub fn checked_add_usize"));
        assert!(res.source.contains("pub struct CheckedUsize"));
        assert!(res.source.contains("pub fn is_pow2_usize"));
        assert!(
            res.std_deps
                .iter()
                .any(|p| p.ends_with(Path::new("std/core/rt.ph"))),
            "expected std/core/rt.ph in std_deps: {:?}",
            res.std_deps
        );
    }

    #[test]
    fn resolves_std_soa_module_group_single_and_newline_imports() {
        let (_tmp, std_dir, app_file) = make_temp_std_workspace();
        fs::write(
            std_dir.join("soa.ph"),
            "fn soa_bias() -> i64 { 10 }\npub fn soa_sum(x: i64) -> i64 { x + soa_bias() }\npub fn soa_len(x: i64) -> i64 { x * 2 }\n",
        )
        .expect("write std/soa.ph");

        let src_mod = "use std::soa;\npub fn main() -> i64 { soa_sum(5) }\n";
        let res_mod = resolve_std_source_with_deps(Some(&app_file), src_mod).expect("use std::soa;");
        assert!(res_mod.source.contains("pub fn soa_sum"));
        assert!(res_mod.source.contains("fn soa_bias"));
        assert!(!res_mod.source.contains("pub fn soa_len"));
        assert!(res_mod.std_deps.contains(&std_dir.join("soa.ph")));

        let src_newline = "use std::soa\npub fn main() -> i64 { soa_sum(5) }\n";
        let res_newline =
            resolve_std_source_with_deps(Some(&app_file), src_newline).expect("use std::soa newline");
        assert!(res_newline.source.contains("pub fn soa_sum"));
        assert!(res_newline.std_deps.contains(&std_dir.join("soa.ph")));

        let src_group = "use std::soa::{soa_sum, soa_len};\npub fn main() -> i64 { soa_sum(1) + soa_len(2) }\n";
        let res_group =
            resolve_std_source_with_deps(Some(&app_file), src_group).expect("use std::soa::{...};");
        assert!(res_group.source.contains("pub fn soa_sum"));
        assert!(res_group.source.contains("pub fn soa_len"));
        assert!(res_group.source.contains("fn soa_bias"));
        assert!(res_group.std_deps.contains(&std_dir.join("soa.ph")));

        let src_single = "use std::soa::soa_len;\npub fn main() -> i64 { soa_len(3) }\n";
        let res_single =
            resolve_std_source_with_deps(Some(&app_file), src_single).expect("use std::soa::soa_len;");
        assert!(res_single.source.contains("pub fn soa_len"));
        assert!(!res_single.source.contains("pub fn soa_sum"));
        assert!(res_single.std_deps.contains(&std_dir.join("soa.ph")));

        let err_missing = resolve_std_source(
            Some(&app_file),
            "use std::soa::{does_not_exist};\npub fn main() -> i64 { 0 }\n",
        )
        .expect_err("missing std::soa item should fail");
        assert!(
            err_missing.contains("std::soa") && err_missing.contains("std/soa.ph"),
            "unexpected error: {err_missing}"
        );
    }

    #[test]
    fn importing_type_pulls_matching_impl_methods_and_transitive_deps_only() {
        let (_tmp, std_dir, app_file) = make_temp_std_workspace();
        fs::write(
            std_dir.join("mycoll.ph"),
            r#"
fn t_grow(x: i64) -> i64 { x * 2 }
pub struct T { pub v: i64 }
impl T {
  pub fn new() -> T { T(0) }
  pub fn push(&mut self, x: i64) { self.v = t_grow(x) }
}
pub struct T2 { pub v: i64 }
impl T2 {
  pub fn new() -> T2 { T2(1) }
}
pub struct Other { pub v: i64 }
impl Other {
  pub fn new() -> Other { Other(2) }
}
"#,
        )
        .expect("write mycoll.ph");
        let src = "#![no_prelude]\nuse std::mycoll::T;\npub fn main() -> i64 { 0 }\n";
        let res = resolve_std_source_with_deps(Some(&app_file), src).expect("resolve T");
        assert!(res.source.contains("pub struct T "), "missing struct T:\n{}", res.source);
        assert!(res.source.contains("fn new() -> T"), "missing T__new:\n{}", res.source);
        assert!(res.source.contains("fn push(&mut self, x: i64)"), "missing T__push:\n{}", res.source);
        assert!(res.source.contains("fn t_grow(x: i64)"), "missing transitive dep t_grow:\n{}", res.source);
        assert!(!res.source.contains("struct T2"), "must not pull T2:\n{}", res.source);
        assert!(!res.source.contains("fn new() -> T2"), "must not pull T2__new:\n{}", res.source);
        assert!(!res.source.contains("struct Other"), "must not pull Other:\n{}", res.source);
        assert!(!res.source.contains("fn new() -> Other"), "must not pull Other__new:\n{}", res.source);
    }
}
