//! Finds changes that would be gone without a word.
//!
//! `|x| x * rate` copies `rate` when it is made. A use of it after `rate` changed would go on with
//! the old one, however the function travelled there: under another name, out of an `if`, in a list,
//! through a call. And `fn grow(p: P) { p.n += 1 }` changes a copy nobody ever looks at again.
//!
//! One walk in the order the program runs. Where paths meet, everything either one knew stays.

use super::*;

pub(crate) struct Facts<'a> {
    pub types: &'a HashMap<NodeId, HirType>,
    pub captures: &'a HashMap<NodeId, ClosureCaptureInfo>,
    /// Places handed to something that may change them.
    pub written: &'a HashSet<NodeId>,
}

/// One outside value inside a `|x| ..` made on `line`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Taken {
    line: u32,
    from: usize,
    /// A window onto a list: changes in the list show, only a new window doesn't.
    window: bool,
    old: bool,
}
type Carries = BTreeSet<Taken>;

/// Whose copy changed, and where in the program.
type Change = (usize, u32);

/// What is known at one point of the program.
#[derive(Debug, Clone, Default, PartialEq)]
struct Now {
    carries: BTreeMap<usize, Carries>,
    /// Changes to a copy that nothing has looked at so far.
    unread: BTreeSet<Change>,
}

struct Own {
    name: String,
    /// What to say when a change to this copy is lost. `None`: not a copy worth watching.
    lost: Option<(String, String)>,
    /// `let r = &mut n`: changing `*r` changes `n`.
    points: Vec<usize>,
}

#[derive(Default)]
struct Lap {
    out: Vec<Now>,
    again: Vec<Now>,
}

struct Walk<'a> {
    facts: Facts<'a>,
    vars: Vec<Own>,
    names: Vec<(&'a str, usize)>,
    /// `None` once this path has returned, or gone back to the top of a loop.
    now: Option<Now>,
    laps: Vec<Lap>,
    changes: BTreeMap<Change, Span>,
    looked_at: BTreeSet<Change>,
    found: Vec<TypeDiag>,
}

pub(crate) fn find(prog: &Program, facts: Facts) -> Vec<TypeDiag> {
    let (vars, names, laps, found) = Default::default();
    let mut w = Walk { facts, vars, names, now: None, laps, changes: BTreeMap::new(), looked_at: BTreeSet::new(), found };
    for item in &prog.items {
        if let ItemBody::Fn(f) = &item.body {
            w.vars.clear();
            w.changes.clear();
            w.looked_at.clear();
            w.now = Some(Now::default());
            // `ensures n >= 0` looks at `n` when the function ends, so no change to it goes unseen.
            let mut promised = HashSet::new();
            for c in f.contracts.iter().filter(|c| c.kind == ContractKind::Ensures) {
                names_in(&c.expr, &mut promised);
            }
            for p in &f.sig.params {
                // A function that gives something back may use up a number on the way.
                let number = p.is_mut && f.sig.ret_type.is_none() && w.small(p.id);
                let kind = w.facts.types.get(&p.id).map_or("T".to_string(), |t| t.to_string());
                let unseen = !promised.contains(p.name.as_str());
                let lost = (unseen && (number || w.small_struct(p.id))).then(|| {
                    (
                        format!("`{}` gets its own copy of `{}`, so this change is gone when it ends", f.sig.name, p.name),
                        format!("borrow it with `{0}: &mut {kind}` and call it with `&mut {0}`, or give the changed one back", p.name),
                    )
                });
                w.bind(&p.name, lost);
            }
            w.block(&f.body);
            w.names.clear();
            w.tell_lost();
        }
    }
    w.found
}

fn names_in<'a>(e: &'a Expr, out: &mut HashSet<&'a str>) {
    match &e.kind {
        ExprKind::Path(p) => out.extend(p.segments.first().map(String::as_str)),
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } | ExprKind::FieldAccess { target: expr, .. } => names_in(expr, out),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            names_in(lhs, out);
            names_in(rhs, out);
        }
        ExprKind::Index { target, indices } => {
            names_in(target, out);
            indices.iter().for_each(|i| names_in(i, out));
        }
        ExprKind::Call { callee, args, .. } => {
            names_in(callee, out);
            args.iter().for_each(|a| names_in(&a.value, out));
        }
        _ => {}
    }
}

fn diag(code: &str, message: String, span: Span) -> TypeDiag {
    TypeDiag { code: code.to_string(), message, span, node_id: None }
}

fn root(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(&p.segments[0]),
        ExprKind::FieldAccess { target, .. } | ExprKind::Index { target, .. } => root(target),
        ExprKind::Unary { op: UnaryOp::Deref | UnaryOp::Ref | UnaryOp::RefMut, expr } => root(expr),
        _ => None,
    }
}

/// Shows memory that belongs to something else.
pub(crate) fn is_window(ty: &HirType) -> bool {
    matches!(ty, HirType::Slice { .. } | HirType::RefSlice { .. } | HirType::MutRef { .. } | HirType::Ptr { .. })
}

fn may_hold_function(ty: &HirType) -> bool {
    match ty {
        HirType::Fn { .. } | HirType::TypeParam { .. } | HirType::Infer(_) => true,
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } | HirType::Ptr { inner, .. } => may_hold_function(inner),
        HirType::Array { elem, .. } | HirType::Slice { elem } | HirType::RefSlice { elem, .. } | HirType::Tensor { elem, .. } => {
            may_hold_function(elem)
        }
        HirType::Tuple(ts) => ts.iter().any(may_hold_function),
        HirType::Struct { fields, .. } => fields.iter().any(|(_, t, _)| may_hold_function(t)),
        HirType::Enum { variants, .. } => variants.iter().any(|(_, ts)| ts.iter().any(may_hold_function)),
        _ => false,
    }
}

fn meet(a: Option<Now>, b: Option<Now>) -> Option<Now> {
    let (Some(mut a), Some(b)) = (a.clone(), b.clone()) else { return a.or(b) };
    for (var, taken) in b.carries {
        a.carries.entry(var).or_default().extend(taken);
    }
    a.unread.extend(b.unread);
    Some(a)
}

impl<'a> Walk<'a> {
    fn small_struct(&self, id: NodeId) -> bool {
        matches!(self.facts.types.get(&id), Some(HirType::Struct { mode: Mode::Copy, .. }))
    }

    /// A number, a yes or no, or a list of them: things a function gets a copy of.
    fn small(&self, id: NodeId) -> bool {
        self.facts.types.get(&id).is_some_and(|t| match t {
            HirType::Array { elem, .. } => elem.mode() == Mode::Copy,
            _ => matches!(t, HirType::Bool | HirType::Int(_) | HirType::UInt(_) | HirType::Float(_)),
        })
    }

    fn window(&self, id: NodeId) -> bool {
        self.facts.types.get(&id).is_some_and(is_window)
    }

    fn bind(&mut self, name: &'a str, lost: Option<(String, String)>) -> usize {
        self.vars.push(Own { name: name.to_string(), lost, points: Vec::new() });
        self.names.push((name, self.vars.len() - 1));
        self.vars.len() - 1
    }

    fn var(&self, name: &str) -> Option<usize> {
        self.names.iter().rev().find(|(n, _)| *n == name).map(|(_, v)| *v)
    }

    fn tell_lost(&mut self) {
        let mut told = BTreeSet::new();
        for (change, span) in &self.changes {
            let Some((says, fix)) = &self.vars[change.0].lost else { continue };
            if !self.looked_at.contains(change) && told.insert(change.0) {
                self.found.push(diag("E_CHANGE_LOST", format!("{says}; {fix}"), *span));
            }
        }
    }

    /// This place has a new value now.
    fn change(&mut self, place: &Expr, span: Span) {
        let Some(var) = root(place).and_then(|n| self.var(n)) else { return };
        let whole = matches!(place.kind, ExprKind::Path(_));
        let mut all = vec![var];
        all.extend(&self.vars[var].points);
        let Some(now) = &mut self.now else { return };
        for taken in now.carries.values_mut() {
            *taken = taken.iter().map(|t| Taken { old: t.old || (all.contains(&t.from) && (whole || !t.window)), ..t.clone() }).collect();
        }
        if self.vars[var].lost.is_some() {
            now.unread.insert((var, span.start));
            self.changes.insert((var, span.start), span);
        }
    }

    fn look(&mut self, var: usize) {
        if let Some(now) = &mut self.now {
            self.looked_at.extend(now.unread.iter().filter(|(v, _)| *v == var));
        }
    }

    /// The name is used: what it carries has to be up to date.
    fn use_name(&mut self, name: &str, at: Span) -> Carries {
        let Some(var) = self.var(name) else { return Carries::new() };
        self.look(var);
        let carries = self.now.as_ref().and_then(|n| n.carries.get(&var)).cloned().unwrap_or_default();
        self.up_to_date(&carries, &format!("`{name}`"), at);
        carries
    }

    fn up_to_date(&mut self, carries: &Carries, who: &str, at: Span) {
        let Some(old) = carries.iter().find(|t| t.old) else { return };
        let from = &self.vars[old.from].name;
        let says = format!(
            "{who} still has the old `{from}`: the `|..|` on line {} copied it, and `{from}` has changed since",
            old.line
        );
        if !self.found.iter().any(|d| d.span == at && d.code == "E_CLOSURE_COPY") {
            self.found.push(diag("E_CLOSURE_COPY", says, at));
        }
    }

    fn give(&mut self, var: usize, carries: Carries, fresh: bool) {
        let Some(now) = &mut self.now else { return };
        if carries.is_empty() && !now.carries.contains_key(&var) {
            return;
        }
        let held = now.carries.entry(var).or_default();
        if fresh {
            held.clear();
        }
        held.extend(carries);
    }

    fn block(&mut self, b: &'a Block) -> Carries {
        let mark = self.names.len();
        for s in &b.stmts {
            self.stmt(s);
        }
        let out = b.tail.as_deref().map_or_else(Carries::new, |t| self.tail(t));
        self.names.truncate(mark);
        out
    }

    /// Two laps are enough: what the first one changed is known at the top of the second. One is
    /// enough when it changed nothing that matters here.
    fn lap(&mut self, mut body: impl FnMut(&mut Self)) {
        let mut out = Vec::new();
        for _ in 0..2 {
            let top = self.now.clone();
            self.laps.push(Lap::default());
            body(self);
            let lap = self.laps.pop().unwrap_or_default();
            let ends = lap.again.into_iter().map(Some).fold(self.now.take(), meet);
            self.now = meet(top.clone(), ends);
            out.extend(lap.out);
            if self.now == top {
                break;
            }
        }
        self.now = out.into_iter().map(Some).fold(self.now.take(), meet);
    }

    fn stmt(&mut self, s: &'a Stmt) {
        match s {
            Stmt::Tail(t) => {
                self.tail(t);
            }
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                self.block(body);
            }
            Stmt::While { cond, body, .. } => {
                self.expr(cond);
                self.lap(|w| {
                    w.block(body);
                    w.expr(cond);
                });
            }
            Stmt::ParFor { var, iter, body, .. } => {
                self.expr(iter);
                self.each(None, var, None, body);
            }
            Stmt::For { var_id, var, pair_var, iter, body, .. } => {
                self.expr(iter);
                let lost = self.small_struct(*var_id).then(|| {
                    let list = root(iter).unwrap_or("list");
                    (
                        format!("`{var}` is a copy of what is in the list, so this change never reaches the list"),
                        format!("go by place, `for i in 0..{list}.len() {{ {list}[i]... }}`, and change `{list}[i]`"),
                    )
                });
                self.each(pair_var.as_ref().map(|p| p.1.as_str()), var, lost, body);
            }
        }
    }

    fn each(&mut self, place: Option<&'a str>, var: &'a str, lost: Option<(String, String)>, body: &'a Block) {
        let mark = self.names.len();
        if let Some(place) = place {
            self.bind(place, None);
        }
        self.bind(var, lost);
        self.lap(|w| {
            w.block(body);
        });
        self.names.truncate(mark);
    }

    fn tail(&mut self, t: &'a TailStmt) -> Carries {
        match t {
            TailStmt::Let { pattern, init, .. } => {
                let carries = self.expr(init);
                let points = match &init.kind {
                    ExprKind::Unary { op: UnaryOp::RefMut, expr } => root(expr).and_then(|n| self.var(n)),
                    ExprKind::Index { .. } if self.window(init.id) => root(init).and_then(|n| self.var(n)),
                    _ => None,
                };
                for var in self.pattern(pattern, None) {
                    self.vars[var].points.extend(points);
                    self.give(var, carries.clone(), true);
                }
            }
            TailStmt::Assign { span, lhs, rhs, .. } => {
                let carries = self.expr(rhs);
                self.place(lhs);
                self.change(lhs, *span);
                if let Some(var) = root(lhs).and_then(|n| self.var(n)) {
                    self.give(var, carries, matches!(lhs.kind, ExprKind::Path(_)));
                }
            }
            TailStmt::Return { value, .. } => {
                if let Some(e) = value {
                    self.expr(e);
                }
                self.now = None;
            }
            TailStmt::Break { value, .. } => {
                if let Some(e) = value {
                    self.expr(e);
                }
                if let (Some(now), Some(lap)) = (self.now.take(), self.laps.last_mut()) {
                    lap.out.push(now);
                }
            }
            TailStmt::Continue { .. } => {
                if let (Some(now), Some(lap)) = (self.now.take(), self.laps.last_mut()) {
                    lap.again.push(now);
                }
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
                self.expr(cond);
            }
            TailStmt::Expr(e) => return self.expr(e),
        }
        Carries::new()
    }

    fn pattern(&mut self, p: &'a Pattern, whose: Option<&str>) -> Vec<usize> {
        match &p.kind {
            PatternKind::Path(path) if path.segments.len() == 1 => {
                let name = path.segments[0].as_str();
                let lost = whose.filter(|_| self.small_struct(p.id)).map(|what| {
                    (
                        format!("`{name}` is a copy of what is in {what}, so this change is lost"),
                        "make a new one from it and store that".to_string(),
                    )
                });
                vec![self.bind(name, lost)]
            }
            PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
                ps.iter().flat_map(|p| self.pattern(p, whose)).collect()
            }
            _ => Vec::new(),
        }
    }

    /// A place about to change. Its positions are read, the place itself isn't.
    fn place(&mut self, e: &'a Expr) {
        match &e.kind {
            ExprKind::Path(_) => {}
            ExprKind::FieldAccess { target, .. } => self.place(target),
            ExprKind::Unary { op: UnaryOp::Deref, expr } => self.place(expr),
            ExprKind::Index { target, indices } => {
                self.place(target);
                for i in indices {
                    self.expr(i);
                }
            }
            _ => {
                self.expr(e);
            }
        }
    }

    fn all(&mut self, es: impl IntoIterator<Item = &'a Expr>) -> Carries {
        es.into_iter().fold(Carries::new(), |mut all, e| {
            all.extend(self.expr(e));
            all
        })
    }

    /// What the value of `e` carries along.
    fn expr(&mut self, e: &'a Expr) -> Carries {
        let carries = self.parts(e);
        if carries.is_empty() || self.facts.types.get(&e.id).is_some_and(may_hold_function) {
            carries
        } else {
            Carries::new()
        }
    }

    fn parts(&mut self, e: &'a Expr) -> Carries {
        match &e.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => self.use_name(&p.segments[0], e.span),
            ExprKind::Literal(_)
            | ExprKind::Path(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => Carries::new(),
            ExprKind::Tuple(es) | ExprKind::Array(es) => self.all(es),
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => self.block(b),
            ExprKind::Alloc { size, .. } => self.expr(size),
            ExprKind::TensorNew { dims, args, .. } => self.all(dims.iter().chain(args.iter().map(|a| &a.value))),
            ExprKind::MpsNew { length, chi, args, .. } => {
                self.all([length.as_ref(), chi.as_ref()].into_iter().chain(args.iter().map(|a| &a.value)))
            }
            ExprKind::Unary { op, expr } => {
                let carries = self.expr(expr);
                if *op == UnaryOp::RefMut {
                    self.change(expr, e.span);
                    // Whoever gets it may look at it as well.
                    if let Some(var) = root(expr).and_then(|n| self.var(n)) {
                        self.look(var);
                    }
                }
                carries
            }
            ExprKind::Cast { expr, .. } | ExprKind::FieldAccess { target: expr, .. } => self.expr(expr),
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                self.all([lhs.as_ref(), rhs.as_ref()])
            }
            ExprKind::Index { target, indices } => {
                let carries = self.expr(target);
                self.all(indices);
                carries
            }
            ExprKind::Call { callee, args, .. } => self.call(e, callee, args),
            ExprKind::If { cond, then_block, else_branch } => {
                self.expr(cond);
                let before = self.now.clone();
                let mut carries = self.block(then_block);
                let after = std::mem::replace(&mut self.now, before);
                carries.extend(match else_branch {
                    Some(ElseBranch::Block(b)) => self.block(b),
                    Some(ElseBranch::If(x)) => self.expr(x),
                    None => Carries::new(),
                });
                self.now = meet(after, self.now.take());
                carries
            }
            ExprKind::Match { scrutinee, arms } => {
                let mut carries = self.expr(scrutinee);
                let what = root(scrutinee).map_or("the value".to_string(), |n| format!("`{n}`"));
                let before = self.now.clone();
                let mut after = None;
                for a in arms {
                    self.now = before.clone();
                    let mark = self.names.len();
                    for var in self.pattern(&a.pattern, Some(&what)) {
                        self.give(var, carries.clone(), true);
                    }
                    let more = self.expr(&a.body);
                    carries.extend(more);
                    self.names.truncate(mark);
                    after = meet(after, self.now.take());
                }
                self.now = if arms.is_empty() { before } else { after };
                carries
            }
            ExprKind::ParReduce { init, var, iter, body, .. } => {
                self.all([init.as_ref(), iter.as_ref()]);
                self.each(None, var, None, body);
                Carries::new()
            }
            ExprKind::Closure { params, body, .. } => self.closure(e, params, body),
        }
    }

    fn call(&mut self, e: &'a Expr, callee: &'a Expr, args: &'a [Arg]) -> Carries {
        let on = match &callee.kind {
            ExprKind::FieldAccess { target, .. } => Some(target.as_ref()),
            _ => None,
        };
        let changed = on.filter(|t| self.facts.written.contains(&t.id));
        let mut carries = self.expr(on.unwrap_or(callee));
        carries.extend(self.all(args.iter().map(|a| &a.value)));
        for a in args {
            // `add(r, 1)` with `let r = &mut n` changes `n`.
            if let Some(var) = root(&a.value).and_then(|n| self.var(n)) {
                if !self.vars[var].points.is_empty() && matches!(a.value.kind, ExprKind::Path(_)) {
                    self.change(&a.value, e.span);
                    self.look(var);
                }
            }
        }
        if let Some(target) = changed {
            self.change(target, e.span);
            if let Some(var) = root(target).and_then(|n| self.var(n)) {
                if !matches!(self.facts.types.get(&e.id), Some(HirType::Unit)) {
                    self.look(var);
                }
                self.give(var, carries.clone(), false);
            }
        }
        if matches!(self.facts.types.get(&e.id), Some(HirType::Never)) {
            self.now = None;
        }
        carries
    }

    fn closure(&mut self, e: &'a Expr, params: &'a [ClosureParam], body: &'a Expr) -> Carries {
        let mut carries = Carries::new();
        if let Some(info) = self.facts.captures.get(&e.id) {
            for (decl, name, mode) in &info.captured {
                let Some(var) = self.var(name) else { continue };
                if let Some(held) = self.now.as_ref().and_then(|n| n.carries.get(&var)) {
                    carries.extend(held.iter().cloned());
                }
                if *mode == Mode::Copy {
                    carries.insert(Taken { line: e.span.line, from: var, window: self.window(*decl), old: false });
                }
            }
        }
        let (before, laps, mark) = (self.now.clone(), std::mem::take(&mut self.laps), self.names.len());
        for p in params {
            let lost = self.small_struct(p.id).then(|| {
                (
                    format!("the `|..|` gets its own copy of `{}`, so this change is gone when it ends", p.name),
                    format!("give the changed one back and keep it: `{0} = change({0})`", p.name),
                )
            });
            self.bind(&p.name, lost);
        }
        self.expr(body);
        self.names.truncate(mark);
        (self.now, self.laps) = (before, laps);
        carries
    }
}
