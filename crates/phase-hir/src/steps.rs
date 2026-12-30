//! Every function as a flat list of steps, in the order the build does them.
//!
//! `emit.rs` decides what is made, moved and freed, and when. This is the same decision
//! written down where the type checker can read it, so that the check of freed memory
//! (`outlive.rs`) doesn't have to guess it from the source text. `tests/steps_e2e.rs` compares
//! the two: the drop flags, frees and calls in the built code have to come in the order of
//! these steps.
//!
//! The rules, all from `emit.rs`: a value nobody named belongs to the innermost scope
//! (`register_temp_aff`), a line frees its unnamed values only when what it leaves behind
//! can't look at them (`type_may_borrow_temp`), an assignment finds its place before it works
//! out the new value, and a scope frees what it owns last to first (`emit_scope_cleanup`).
//!
//! Every value has a slot of its own, also one that owns nothing, and branches and loops are
//! labels and jumps. So whoever walks the list needs no memory of the source: what a view
//! looks at sits in its slot, and changes there when a later step frees it.

use crate::{ClosureCaptureInfo, HirType};
use phase_ast::*;
use phase_lexer::Span;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A variable, a parameter or an unnamed value.
#[derive(Debug, Clone)]
pub struct Slot {
    /// `tmp` for an unnamed value.
    pub name: String,
    /// A variable or a parameter. One of those can be called `tmp` too.
    pub named: bool,
    pub ty: HirType,
    /// Frees its memory when its scope ends.
    pub owned: bool,
    /// Came into a closure from outside, which then holds it.
    pub caught: bool,
    /// A loop's copy of an item, whose memory stays the list's.
    pub lent: bool,
    /// The pattern that names it, or the expression that makes it.
    pub born: Span,
}

/// A slot, or a field somewhere in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub slot: usize,
    pub fields: Vec<String>,
}

/// Where something is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    pub slot: usize,
    /// Behind the view in the slot, rather than in the slot itself.
    pub behind: bool,
    pub fields: Vec<String>,
    /// One of several items, all under the same name here.
    pub many: bool,
    /// In the memory that the place owns.
    pub inner: bool,
}

/// What happens to a value once the piece of source it is filed under is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkKind {
    /// The memory goes on to another owner.
    Moved,
    /// What the place still owns is freed.
    Freed,
    /// Explicit `drop(...)` at the call site, distinct from scope-end cleanup.
    Spent,
    /// The value was copied out from behind a view, so two would free it.
    Twice,
    /// A region closes here.
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub kind: MarkKind,
    /// `None` for a value nobody named.
    pub name: Option<String>,
    /// Start and end of what names or makes it.
    pub born: (u32, u32),
    pub fields: Vec<String>,
    /// When `kind == Twice`, the duplicated source value/view.
    pub source_name: Option<String>,
    pub source_born: Option<(u32, u32)>,
    /// `true` when `kind == Twice` comes from an open generic `TypeParam`.
    pub open: bool,
    /// `true` when freeing behind a view/index (`xs[i] = ...`, `*p = ...`, `drop(xs[i])`).
    pub behind: bool,
    /// Region name when `kind == Closed`.
    pub region: Option<String>,
}

/// The moves and frees of a program partitioned per body (`mark_body_key`), under the start
/// and end of the expression, block or statement that each belongs to.
pub type Marks = BTreeMap<String, BTreeMap<(u32, u32), Vec<Mark>>>;

/// Stable key partitioning marks per function or closure body.
pub fn mark_body_key(name: Option<&str>, span: Span) -> String {
    match name {
        Some(n) => n.to_string(),
        None => format!("|:{}:{}", span.start, span.end),
    }
}

/// Side-table metadata attached to a step index so `marks()` can emit complete marks for
/// `FreeBehind`, `Close`, `Spend`, and `Twice` without altering `Step` itself.
#[derive(Debug, Clone)]
pub enum MarkHint {
    FreeBehind(At),
    Spent(At),
    TwiceSource(At),
    Close(String),
}

/// Why a slot ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Block,
    Line,
    Region,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A function written in Phase.
    Known(String),
    /// A closure: its value, and where it is kept.
    Value(usize, At),
    /// A library function or method.
    Builtin,
}

#[derive(Debug, Clone)]
pub struct Given {
    pub slot: usize,
    pub ty: HirType,
    pub span: Span,
}

#[derive(Debug)]
pub struct Run {
    pub to: usize,
    pub name: String,
    pub what: What,
    pub given: Vec<Given>,
    /// `None` inside is the region of the caller.
    pub region: Option<Option<usize>>,
}

#[derive(Debug)]
pub enum Step {
    // What the build does. `show` prints these.
    /// The place owns the memory of a new value from here on.
    Make(Place),
    /// The memory goes to the second slot, so this place won't free it.
    Move(Place, usize),
    /// What the place still owns is freed.
    Free(Place),
    /// A value with no slot of its own is freed: behind a reference, in a list, or thrown away.
    FreeBehind,
    /// `None` when what runs is a value: a closure.
    Call(Option<String>),
    /// A region closes, with everything in it.
    Close,

    // What looks at what.
    /// The slot starts empty.
    New(usize),
    /// The slot is a view of this place.
    Look(usize, At),
    /// The slot gets what is in this place.
    Load(usize, At),
    /// This part of the slot gets the value of another, memory included. The flag is set when
    /// there may be more in the same part.
    Put(Place, Place, bool),
    /// The place that the first slot looks at gets the value of the second. The flag is set
    /// when nothing of the old value stays.
    Store(usize, usize, bool),
    /// These parts of what the slot looks at own memory and are about to get a new value.
    Renew(usize, Vec<Vec<String>>),
    /// The memory of this place is freed on purpose, by the one named.
    Spend(At, String),
    /// Something that owns memory is copied without moving it, so two would free it. The flag
    /// is set when only the caller knows whether it owns any.
    Twice(bool),
    /// Memory in a region; `None` is the region of the caller. The flag is set for a value
    /// that lives there, not a view.
    Alloc(usize, Option<usize>, bool),
    /// The first slot is an item of the list that the second looks at. The flag is set when a
    /// library list makes it new.
    Item(usize, usize, bool),
    /// The slot gets a copy of an item of the list that the second looks at. What the item owns
    /// stays the list's: these parts of it. The flag is set for a copy of all items at once.
    Lent(usize, usize, Vec<Vec<String>>, bool),
    /// The view in the slot was opened by a `match`, so it can be of any part.
    Vague(usize),
    /// Used here, as this in the message.
    Use(usize, &'static str),
    /// The slot holds the code of this function or closure.
    Code(usize, Code),
    Run(Run),
    /// The slot is gone, and what it still owned with it.
    End(usize, Why),
    /// Slots from here on that nothing looks at are not needed any more.
    Forget(usize, usize),
    Label(usize),
    Jump(usize),
    /// Goes on, or jumps.
    Maybe(usize),
    Return(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    Fn(String),
    /// By its place in the list of bodies.
    Closure(usize),
}

#[derive(Debug, Default)]
pub struct Body {
    /// `None` for a closure.
    pub name: Option<String>,
    /// Span of the function item or closure body, used to partition marks.
    pub span: Span,
    pub slots: Vec<Slot>,
    pub steps: Vec<(Step, Span)>,
    /// Side-table hints for `FreeBehind`, `Spend`, `Twice`, and `Close` keyed by step index.
    pub hints: BTreeMap<usize, MarkHint>,
    /// What comes in: first what a closure caught, then the parameters.
    pub params: Vec<usize>,
    pub caught: usize,
    pub labels: usize,
}

#[derive(Default)]
struct Scope {
    /// Everything that ends with the scope.
    slots: Vec<usize>,
    names: Vec<(String, At)>,
    region: Option<(String, usize)>,
    /// Where `continue` and `break` go.
    ends: Option<(usize, usize)>,
}

struct Lower<'a> {
    types: &'a HashMap<NodeId, HirType>,
    captures: &'a HashMap<NodeId, ClosureCaptureInfo>,
    /// What is in each struct and enum.
    named: &'a HashMap<String, HirType>,
    fns: HashMap<&'a str, &'a FnDecl>,
    /// Expressions that run a function written in Phase without naming it: a method, `x[i]`.
    unnamed: HashMap<NodeId, &'a str>,
    makers: HashMap<&'a str, ()>,
    out: Vec<Body>,
    body: Body,
    scopes: Vec<Scope>,
    temps: HashMap<NodeId, usize>,
    /// What the function hands back.
    ret: usize,
    /// `fn f(..) in r`
    of_caller: Option<String>,
    /// Set after `return`, `break` or `continue`: the build writes nothing here.
    gone: bool,
    /// The function or expression being worked out.
    around: Span,
}

pub fn lower(
    prog: &Program,
    types: &HashMap<NodeId, HirType>,
    captures: &HashMap<NodeId, ClosureCaptureInfo>,
    named: &HashMap<String, HirType>,
    unnamed: HashMap<NodeId, &str>,
) -> Vec<Body> {
    let mut l = Lower {
        types,
        named,
        captures,
        unnamed,
        fns: HashMap::new(),
        makers: HashMap::new(),
        out: Vec::new(),
        body: Body::default(),
        scopes: Vec::new(),
        temps: HashMap::new(),
        ret: 0,
        of_caller: None,
        gone: false,
        around: Span::default(),
    };
    for it in &prog.items {
        match &it.body {
            ItemBody::Fn(f) => drop(l.fns.insert(&f.sig.name, f)),
            ItemBody::Struct(s) => drop(l.makers.insert(&s.name, ())),
            ItemBody::Enum(e) => drop(l.makers.insert(&e.name, ())),
            _ => {}
        }
    }
    for it in &prog.items {
        let ItemBody::Fn(f) = &it.body else { continue };
        l.body.name = Some(f.sig.name.clone());
        l.body.span = it.span;
        l.around = it.span;
        l.of_caller.clone_from(&f.sig.in_region);
        l.scopes.push(Scope::default());
        for p in &f.sig.params {
            let ty = l.ty(p.id);
            let slot = l.name(&p.name, ty, true, p.span);
            l.body.params.push(slot);
        }
        // The build checks these on the way in. What they make lasts as long as the function.
        for c in f.contracts.iter().filter(|c| c.kind == ContractKind::Requires) {
            l.expr(&c.expr);
        }
        l.ret = l.value(OPEN);
        l.block(&f.body, l.ret);
        let at = match f.body.tail.as_deref() {
            Some(TailStmt::Expr(e)) => e.span,
            _ => f.body.span,
        };
        l.hand_back(f.body.span, at);
        let body = std::mem::take(&mut l.body);
        l.out.push(body);
        l.scopes.clear();
        l.gone = false;
    }
    l.out
}

/// The name of an item of a list, when it isn't known which. `[0]` and so on when it is.
pub(crate) const ITEM: &str = "[]";

/// A type that nothing is known about.
const OPEN: HirType =
    HirType::TypeParam { name: String::new(), mode: Mode::Aff, is_dup: false };

/// Whether a value of this type frees memory when it goes.
pub(crate) fn owns(t: &HirType) -> bool {
    match t {
        HirType::Tensor { .. } | HirType::Mps { .. } | HirType::QReg { .. } => true,
        HirType::Fn { mode, .. } => *mode != Mode::Copy,
        HirType::Array { elem, .. } => owns(elem),
        HirType::Tuple(ts) => ts.iter().any(owns),
        HirType::Struct { fields, .. } => fields.iter().any(|f| owns(&f.1)),
        HirType::Enum { variants, .. } => variants.iter().any(|v| v.1.iter().any(owns)),
        _ => false,
    }
}

/// Whether the build keeps the unnamed values of a line that leaves such a value behind.
fn may_look(t: &HirType) -> bool {
    !matches!(
        t,
        HirType::Tensor { .. } | HirType::Mps { .. } | HirType::QReg { .. } | HirType::SoaTable { .. }
    ) && (is_view(t)
        || matches!(
            t,
            HirType::Str
                | HirType::Fn { .. }
                | HirType::Tuple(_)
                | HirType::Struct { .. }
                | HirType::Enum { .. }
                | HirType::Array { .. }
                | HirType::Named(_)
        ))
}

fn is_view(t: &HirType) -> bool {
    use HirType::*;
    matches!(t, Ref { .. } | MutRef { .. } | RefSlice { .. } | Slice { .. })
}

/// Whether the build keeps what this looks at apart from it: text counts here too.
pub(crate) fn looks(t: &HirType) -> bool {
    is_view(t) || matches!(t, HirType::Str)
}

/// Whether a value of this type can have a view in it.
pub(crate) fn holds(t: &HirType) -> bool {
    match t {
        HirType::Fn { .. } | HirType::Infer(_) | HirType::TypeParam { .. } => true,
        HirType::Tensor { elem, .. } | HirType::Array { elem, .. } => holds(elem),
        HirType::SoaTable { fields, .. } => fields.iter().any(|f| holds(&f.1)),
        HirType::Struct { fields, .. } => fields.iter().any(|f| holds(&f.1)),
        HirType::Tuple(ts) => ts.iter().any(holds),
        HirType::Enum { variants, .. } => variants.iter().any(|v| v.1.iter().any(holds)),
        t => looks(t),
    }
}

/// A view of a list, rather than of the place it is kept in.
fn is_slice(t: &HirType) -> bool {
    match t {
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => {
            matches!(**inner, HirType::Slice { .. })
        }
        t => matches!(t, HirType::RefSlice { .. } | HirType::Slice { .. }),
    }
}

/// How many views stand between a value of this type and what it looks at. `None` when the
/// type is left open.
fn depth(t: &HirType) -> Option<usize> {
    match t {
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => match **inner {
            HirType::Slice { .. } => Some(1),
            _ => Some(1 + depth(inner)?),
        },
        HirType::TypeParam { .. } | HirType::Infer(_) => None,
        t => Some(looks(t) as usize),
    }
}

/// The name of a variable or function. `Shape::Empty` is neither, whatever else has that name.
fn alone(p: &Path) -> Option<&str> {
    if let [name] = &p.segments[..] { Some(name) } else { None }
}

/// Every place in a value of this type where it owns memory, as deep as the type goes.
fn owning(t: &HirType, at: &[String], out: &mut Vec<Vec<String>>) {
    let mut part = |field: String, t: &HirType| owning(t, &[at, &[field]].concat(), out);
    match t {
        t if !frees(t) => {}
        HirType::Struct { fields, .. } => fields.iter().for_each(|f| part(f.0.clone(), &f.1)),
        HirType::Tuple(ts) => ts.iter().enumerate().for_each(|(i, t)| part(i.to_string(), t)),
        HirType::Array { elem, .. } => part(ITEM.into(), elem),
        HirType::Enum { variants, .. } => {
            for (name, ts) in variants {
                ts.iter().enumerate().for_each(|(i, t)| part(format!("{name}#{i}"), t));
            }
        }
        _ => out.push(at.to_vec()),
    }
}

fn pointee(mut t: HirType) -> HirType {
    while let HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } = t {
        t = *inner;
    }
    t
}

/// A type left open that may own memory. `copy T` never does, `fits.rs` sees to that.
pub(crate) fn unknown(t: &HirType) -> bool {
    matches!(t, HirType::TypeParam { mode, .. } if *mode != Mode::Copy)
}

/// The parts of a value that own memory: of a struct its fields, else all of it.
pub(crate) fn parts(t: &HirType) -> Vec<Vec<String>> {
    match t {
        HirType::Struct { fields, .. } => {
            fields.iter().filter(|f| frees(&f.1)).map(|f| vec![f.0.clone()]).collect()
        }
        t if frees(t) || unknown(t) => vec![vec![]],
        _ => vec![],
    }
}

/// Like `owns`, with what the build frees without a flag.
pub(crate) fn frees(t: &HirType) -> bool {
    owns(t) || matches!(t, HirType::SoaTable { .. } | HirType::Named(_))
}

/// A library list, whose items are made new each time one is asked for.
fn makes_items(t: HirType) -> bool {
    matches!(pointee(t), HirType::Struct { .. } | HirType::Named(_))
}

impl At {
    fn of(slot: usize) -> At {
        At { slot, behind: false, fields: vec![], many: false, inner: false }
    }
    fn behind(slot: usize) -> At {
        At { behind: true, ..At::of(slot) }
    }
}

fn part(slot: usize, field: Option<String>) -> Place {
    Place { slot, fields: field.into_iter().collect() }
}

impl<'a> Lower<'a> {
    fn ty(&self, id: NodeId) -> HirType {
        self.types.get(&id).map_or(HirType::Unit, |t| self.whole(t, &mut Vec::new()))
    }

    /// The type of `e`. Inside a closure the type checker leaves some open that its
    /// parameters settle later, and a field can go by the type of what is stored in it.
    fn of(&self, e: &Expr) -> HirType {
        let ty = self.ty(e.id);
        let field = matches!(e.kind, ExprKind::FieldAccess { .. });
        if !field && !matches!(ty, HirType::Unit | HirType::Infer(_)) {
            return ty;
        }
        let known = match &e.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let at = self.find(&p.segments[0]).filter(|at| !at.behind);
                at.map(|at| self.body.slots[at.slot].ty.clone())
            }
            ExprKind::FieldAccess { target, field } => match pointee(self.of(target)) {
                HirType::Struct { fields, .. } => {
                    fields.into_iter().find(|f| f.0 == *field).map(|f| f.1)
                }
                _ => None,
            },
            _ => None,
        };
        known.unwrap_or(ty)
    }

    /// The type with what is in it written out. One that holds itself stays a name there.
    fn whole(&self, t: &HirType, around: &mut Vec<String>) -> HirType {
        let mut t = t.clone();
        match &mut t {
            HirType::Named(n) => {
                if let Some(real) = self.named.get(n.as_str()).filter(|_| !around.contains(n)) {
                    around.push(n.clone());
                    t = self.whole(real, around);
                    around.pop();
                }
            }
            HirType::Tuple(ts) => ts.iter_mut().for_each(|t| *t = self.whole(t, around)),
            HirType::Struct { fields, .. } => {
                fields.iter_mut().for_each(|f| f.1 = self.whole(&f.1, around));
            }
            HirType::Enum { variants, .. } => {
                let inner = variants.iter_mut().flat_map(|v| &mut v.1);
                inner.for_each(|t| *t = self.whole(t, around));
            }
            HirType::Array { elem, .. } => **elem = self.whole(elem, around),
            _ => {}
        }
        t
    }

    fn step_hint(&mut self, s: Step, span: Span, hint: MarkHint) {
        if !self.gone {
            let idx = self.body.steps.len();
            let span = self.real(span);
            self.body.steps.push((s, span));
            self.body.hints.insert(idx, hint);
        }
    }

    fn step(&mut self, s: Step, span: Span) {
        if !self.gone {
            let span = self.real(span);
            self.body.steps.push((s, span));
        }
    }

    /// What stands in the braces of a text is read apart from the file, and its place counts
    /// from there. A message then shows the line that the text is on.
    fn real(&self, span: Span) -> Span {
        let around = self.around;
        if around.start <= span.start && span.end <= around.end { span } else { around }
    }

    fn slot(&mut self, name: &str, ty: HirType, owned: bool) -> usize {
        self.body.slots.push(Slot { name: name.into(), named: false, ty, owned, caught: false, lent: false, born: Span::default() });
        self.body.slots.len() - 1
    }

    /// A slot that no scope has to end, because nothing can look at it.
    fn value(&mut self, ty: HirType) -> usize {
        self.slot("tmp", ty, false)
    }

    fn label(&mut self) -> usize {
        self.body.labels += 1;
        self.body.labels - 1
    }

    fn scope(&mut self) -> &mut Scope {
        self.scopes.last_mut().expect("in a scope")
    }

    /// The innermost scope ends this slot, and frees it if it owns memory.
    fn keep(&mut self, slot: usize) {
        if !self.gone && !self.scope().slots.contains(&slot) {
            self.scope().slots.push(slot);
        }
    }

    fn make(&mut self, slot: usize, span: Span) {
        self.body.slots[slot].owned = true;
        self.body.slots[slot].born = self.real(span);
        self.step(Step::Make(part(slot, None)), span);
        self.keep(slot);
    }

    /// A variable. What it starts with comes after this.
    fn name(&mut self, name: &str, ty: HirType, owned: bool, span: Span) -> usize {
        let owned = owned && owns(&ty);
        let slot = self.slot(name, ty, owned);
        self.body.slots[slot].named = true;
        self.body.slots[slot].born = self.real(span);
        if owned {
            self.make(slot, span);
        }
        self.keep(slot);
        self.scope().names.push((name.into(), At::of(slot)));
        slot
    }

    fn find(&self, name: &str) -> Option<At> {
        let mut names = self.scopes.iter().rev().flat_map(|s| s.names.iter().rev());
        names.find(|n| n.0 == name).map(|n| n.1.clone())
    }

    /// The slot that frees `e`, if one does.
    fn place(&self, e: &Expr) -> Option<Place> {
        if let Some(&slot) = self.temps.get(&e.id) {
            return Some(part(slot, None));
        }
        match &e.kind {
            ExprKind::Path(p) if p.segments.len() == 1 => {
                let at = self.find(&p.segments[0])?;
                (!at.behind && self.body.slots[at.slot].owned).then(|| part(at.slot, None))
            }
            ExprKind::FieldAccess { target, field } => {
                let HirType::Struct { fields, .. } = self.of(target) else { return None };
                let mut at = self.place(target)?;
                fields.iter().find(|f| f.0 == *field && owns(&f.1))?;
                at.fields.push(field.clone());
                Some(at)
            }
            _ => None,
        }
    }

    /// `e` was worked out into `slot`, and what it owns goes there for good.
    fn moved(&mut self, e: &Expr, slot: usize) {
        match self.place(e) {
            Some(p) => self.step(Step::Move(p, slot), e.span),
            None => {
                let kept = match &e.kind {
                    // `Shape::Empty` is a new value, not a variable.
                    ExprKind::Path(p) => alone(p).is_some_and(|n| self.find(n).is_some()),
                    ExprKind::FieldAccess { .. } | ExprKind::Index { .. } => true,
                    ExprKind::Unary { op, .. } => *op == UnaryOp::Deref,
                    _ => false,
                };
                let ty = self.of(e);
                let open = matches!(ty, HirType::TypeParam { .. });
                let own = matches!(&e.kind, ExprKind::Path(_));
                if kept && (owns(&ty) || open && !own) {
                    let src = match &e.kind {
                        ExprKind::Path(p) => alone(p).and_then(|n| self.find(n)),
                        ExprKind::Unary { op: UnaryOp::Deref, expr: inner } => {
                            if let ExprKind::Path(p) = &inner.kind {
                                alone(p).and_then(|n| self.find(n))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(at) = src {
                        self.step_hint(Step::Twice(open), e.span, MarkHint::TwiceSource(at));
                    } else {
                        self.step(Step::Twice(open), e.span);
                    }
                }
            }
        }
    }

    /// Ends the scopes from `from` inwards, last to first. They stay open.
    fn leave(&mut self, from: usize, span: Span) {
        for i in (from..self.scopes.len()).rev() {
            for slot in self.scopes[i].slots.clone().into_iter().rev() {
                self.end(slot, Why::Block, span);
            }
            if let Some((rname, slot)) = self.scopes[i].region.clone() {
                self.step_hint(Step::Close, span, MarkHint::Close(rname));
                self.step(Step::End(slot, Why::Region), span);
            }
        }
    }

    fn end(&mut self, slot: usize, why: Why, span: Span) {
        if self.body.slots[slot].owned {
            self.step(Step::Free(part(slot, None)), span);
        }
        self.step(Step::End(slot, why), span);
    }

    fn within(&mut self, scope: Scope, span: Span, f: impl FnOnce(&mut Self)) {
        self.scopes.push(scope);
        f(self);
        self.leave(self.scopes.len() - 1, span);
        self.scopes.pop();
    }

    fn mark(&self) -> usize {
        self.scopes.last().map_or(0, |s| s.slots.len())
    }

    /// Ends the unnamed values made since `mark`.
    fn drain(&mut self, mark: usize, span: Span) {
        if self.gone {
            return;
        }
        let slots = &mut self.scope().slots;
        for slot in slots.split_off(mark.min(slots.len())).into_iter().rev() {
            self.end(slot, Why::Line, span);
        }
    }

    fn put(&mut self, to: Place, from: usize, more: bool, span: Span) {
        self.step(Step::Put(to, part(from, None), more), span);
    }

    /// A new slot that is a view of `at`.
    fn view(&mut self, at: At, span: Span) -> usize {
        let to = self.value(HirType::Infer(0));
        self.step(Step::Look(to, at), span);
        to
    }

    /// What comes back leaves in `ret`, once everything here has ended.
    fn hand_back(&mut self, end: Span, at: Span) {
        self.leave(0, end);
        self.step(Step::Return(self.ret), at);
        self.gone = true;
    }

    /// The value of a block goes to `to`.
    fn block(&mut self, b: &Block, to: usize) {
        self.within(Scope::default(), b.span, |l| {
            for s in &b.stmts {
                l.stmt(s);
            }
            if let Some(t) = b.tail.as_deref() {
                l.tail(t, Some(to));
            }
        });
        let at = match b.tail.as_deref() {
            Some(TailStmt::Expr(e)) => e.span,
            _ => b.span,
        };
        self.step(Step::Use(to, "the value handed back"), at);
    }

    fn block_for_nothing(&mut self, b: &Block) {
        let to = self.value(HirType::Unit);
        self.block(b, to);
    }

    fn stmt(&mut self, s: &Stmt) {
        if self.gone {
            return;
        }
        let first = self.body.slots.len();
        match s {
            Stmt::Tail(t) => self.tail(t, None),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => self.block_for_nothing(body),
            Stmt::For { pair_var, var_id, var, iter, body, span, .. } => {
                let mark = self.mark();
                let first = pair_var.as_ref().map(|(id, name, _)| (*id, name.as_str()));
                self.each(first, (*var_id, var), iter, body);
                self.after_loop(iter, *span, mark);
            }
            Stmt::ParFor { var_id, var, iter, body, span, .. } => {
                let mark = self.mark();
                self.each(None, (*var_id, var), iter, body);
                self.after_loop(iter, *span, mark);
            }
            Stmt::While { cond, body, .. } => {
                let (top, end) = (self.label(), self.label());
                self.step(Step::Label(top), cond.span);
                self.within(Scope::default(), cond.span, |l| _ = l.expr(cond));
                self.step(Step::Maybe(end), cond.span);
                let scope = Scope { ends: Some((top, end)), ..Scope::default() };
                self.within(scope, body.span, |l| l.block_for_nothing(body));
                self.step(Step::Jump(top), body.span);
                self.gone = false;
                self.step(Step::Label(end), body.span);
            }
        }
        let last = self.body.slots.len();
        self.step(Step::Forget(first, last), self.body.steps.last().map_or(Span::default(), |s| s.1));
    }

    /// The unnamed values of a list are freed after the loop, those of `a..b` with the scope.
    fn after_loop(&mut self, iter: &Expr, span: Span, mark: usize) {
        if !matches!(iter.kind, ExprKind::Range { .. }) {
            self.drain(mark, span);
        }
    }

    /// A loop over `iter`, which is worked out once. `pair` is `k` in `for (k, v) in ..`.
    fn each(&mut self, pair: Option<(NodeId, &str)>, (id, var): (NodeId, &str), iter: &Expr, body: &Block) {
        let (list, items) = match iter.kind {
            ExprKind::Range { .. } => {
                let range = self.expr(iter);
                (range, range)
            }
            _ => {
                let at = self.at(iter);
                let list = self.view(At { inner: true, many: true, ..at.clone() }, iter.span);
                let ty = self.of(iter);
                let mut items = list;
                if let HirType::Array { elem, .. } = &ty {
                    // The loop walks over a copy made before it starts. What the list gets later
                    // isn't seen there, and what it frees later is still looked at.
                    let mut parts = Vec::new();
                    owning(elem, &[], &mut parts);
                    let copy = self.value(ty.clone());
                    self.step(Step::Load(copy, at), iter.span);
                    self.step(Step::Lent(copy, list, parts, true), iter.span);
                    items = self.view(At { inner: true, many: true, ..At::of(copy) }, iter.span);
                }
                (list, items)
            }
        };
        let (top, end) = (self.label(), self.label());
        self.step(Step::Label(top), iter.span);
        self.step(Step::Use(list, "the list this loop walks over"), iter.span);
        self.step(Step::Maybe(end), iter.span);
        let made = makes_items(self.of(iter));
        let scope = Scope { ends: Some((top, end)), ..Scope::default() };
        self.within(scope, body.span, |l| {
            if let Some((id, name)) = pair {
                // A count, or a key that is copied out for each round.
                let ty = l.ty(id);
                let slot = l.name(name, ty.clone(), made, iter.span);
                l.step(Step::Item(slot, items, made), iter.span);
                if made {
                    l.lives_here(slot, &ty, iter.span);
                }
            }
            let ty = l.ty(id);
            if owns(&ty) && !made {
                // One place for every item in turn, while the list frees what the items own.
                let mut parts = Vec::new();
                owning(&ty, &[], &mut parts);
                let slot = l.name(var, ty, false, iter.span);
                l.body.slots[slot].lent = true;
                let item = At { many: true, fields: vec![ITEM.into()], ..At::behind(items) };
                l.step(Step::Load(slot, item), iter.span);
                if items == list {
                    l.step(Step::Lent(slot, list, parts, false), iter.span);
                }
            } else {
                let slot = l.name(var, ty.clone(), made, iter.span);
                l.step(Step::Item(slot, items, made), iter.span);
                if made {
                    l.lives_here(slot, &ty, iter.span);
                }
            }
            l.block_for_nothing(body);
        });
        self.step(Step::Jump(top), body.span);
        self.gone = false;
        self.step(Step::Label(end), body.span);
    }

    /// `to` is where the value goes when this is the end of a block.
    fn tail(&mut self, t: &TailStmt, to: Option<usize>) {
        let mark = self.mark();
        match t {
            TailStmt::Expr(e) => {
                let v = self.expr(e);
                if let Some(to) = to {
                    self.moved(e, v);
                    self.put(part(to, None), v, false, e.span);
                } else {
                    self.drain(mark, e.span);
                }
            }
            TailStmt::Let { pattern, init, .. } => {
                let named = matches!(pattern.kind, PatternKind::Path(_)) && self.types.contains_key(&pattern.id);
                let ty = if named { self.ty(pattern.id) } else { self.of(init) };
                let made = self.wanted(init, Some(&ty));
                if !is_view(&ty) {
                    self.moved(init, made);
                }
                // The unnamed values of the line end before the name begins.
                let v = self.value(ty.clone());
                self.put(part(v, None), made, false, init.span);
                if !may_look(&ty) {
                    self.drain(mark, init.span);
                }
                self.bind(pattern, &ty, part(v, None));
            }
            TailStmt::Assign { lhs, op, rhs, .. } => {
                let ty = self.of(lhs);
                let whole = *op == AssignOp::Assign;
                // `r = 5` with `r: &mut i64` writes through `r`.
                let through = match self.of(rhs) {
                    HirType::Unit | HirType::Infer(_) => 0,
                    have => depth(&ty).unwrap_or(0).saturating_sub(depth(&have).unwrap_or(0)),
                };
                let at = if through > 0 {
                    let mut v = self.expr(lhs);
                    for _ in 1..through {
                        v = self.open(v, lhs.span);
                    }
                    At::behind(v)
                } else {
                    self.spot(lhs)
                };
                // A place in a variable stays, one in a list is looked up before the value.
                let fixed = !at.behind && !at.inner;
                let early = (!fixed).then(|| self.view(at.clone(), lhs.span));
                let v = self.expr(rhs);
                // Of a type that isn't known, it may be a slice, which sees the memory itself.
                let open = matches!(ty, HirType::Unit | HirType::Infer(_));
                if open {
                    self.step(Step::Look(v, At { inner: true, ..At::behind(v) }), rhs.span);
                }
                self.fit(v, &ty, rhs.span);
                if whole {
                    self.moved(rhs, v);
                }
                let to = early.unwrap_or_else(|| self.view(at, lhs.span));
                if whole {
                    let new = if through > 0 { pointee(ty.clone()) } else { ty.clone() };
                    if !is_view(&new) && !parts(&new).is_empty() {
                        self.step(Step::Renew(to, parts(&new)), lhs.span);
                    }
                    if let Some(p) = self.place(lhs) {
                        self.step(Step::Free(p.clone()), lhs.span);
                        self.step(Step::Make(p), lhs.span);
                    } else if owns(&ty) {
                        let hint_at = self.place(lhs).map(|p| At { fields: p.fields, ..At::of(p.slot) }).unwrap_or_else(|| At::of(to));
                        self.step_hint(Step::FreeBehind, lhs.span, MarkHint::FreeBehind(hint_at));
                    }
                }
                self.step(Step::Store(to, v, whole), lhs.span);
                if !may_look(&ty) {
                    self.drain(mark, lhs.span);
                }
            }
            TailStmt::Return { value, span, .. } => {
                let mut at = *span;
                self.step(Step::New(self.ret), at);
                if let Some(e) = value {
                    let v = self.expr(e);
                    self.moved(e, v);
                    self.put(part(self.ret, None), v, false, e.span);
                    at = e.span;
                }
                self.hand_back(*span, at);
            }
            TailStmt::Break { span, .. } | TailStmt::Continue { span, .. } => {
                if let Some(i) = self.scopes.iter().rposition(|s| s.ends.is_some()) {
                    self.leave(i, *span);
                    let (top, end) = self.scopes[i].ends.expect("a loop");
                    let out = matches!(t, TailStmt::Break { .. });
                    self.step(Step::Jump(if out { end } else { top }), *span);
                }
                self.gone = true;
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => _ = self.expr(cond),
        }
    }

    /// Gives the names in `p` their part of `from`, which is a `ty`.
    fn bind(&mut self, p: &Pattern, ty: &HirType, from: Place) {
        let open = |i: String| {
            let mut at = from.clone();
            at.fields.push(i);
            at
        };
        match &p.kind {
            PatternKind::Path(path) if path.segments.len() == 1 => {
                let t = self.types.get(&p.id).map_or(ty.clone(), |_| self.ty(p.id));
                let slot = self.name(&path.segments[0], t, true, p.span);
                self.step(Step::Put(part(slot, None), from, false), p.span);
            }
            PatternKind::Tuple(ps) => {
                for (i, q) in ps.iter().enumerate() {
                    let HirType::Tuple(ts) = ty else { break };
                    self.bind(q, ts.get(i).unwrap_or(&HirType::Unit), open(i.to_string()));
                }
            }
            PatternKind::VariantTuple { path, patterns: ps, .. } => {
                let whole = pointee(ty.clone());
                let HirType::Enum { variants, .. } = &whole else { return };
                let of = variants.iter().find(|v| Some(&v.0) == path.segments.last());
                let Some(of) = of else { return };
                for (i, q) in ps.iter().enumerate() {
                    let t = of.1.get(i).unwrap_or(&HirType::Unit);
                    self.bind(q, t, open(format!("{}#{i}", of.0)));
                }
            }
            // Nothing in the arm can name the value, so the build frees it on the way in.
            PatternKind::Wildcard | PatternKind::Str(_) if owns(ty) => {
                let at = At { fields: from.fields, ..At::of(from.slot) };
                self.step_hint(Step::FreeBehind, p.span, MarkHint::FreeBehind(at.clone()));
                self.step_hint(Step::Spend(at.clone(), "_".into()), p.span, MarkHint::Spent(at));
            }
            _ => {}
        }
    }

    /// The value behind the view in `v`.
    fn open(&mut self, v: usize, span: Span) -> usize {
        let to = self.value(OPEN);
        self.step(Step::Load(to, At::behind(v)), span);
        to
    }

    /// Where `e` itself is kept, following views on the way there.
    fn spot(&mut self, e: &Expr) -> At {
        match &e.kind {
            ExprKind::Path(p) => {
                if let Some(at) = alone(p).and_then(|n| self.find(n)) {
                    return at;
                }
            }
            ExprKind::FieldAccess { target, field } => {
                let mut at = self.at(target);
                at.fields.push(field.clone());
                return at;
            }
            _ if self.unnamed.contains_key(&e.id) => {}
            ExprKind::Index { target, indices } if !makes_items(self.of(target)) => {
                let known = matches!(target.kind, ExprKind::Path(_));
                let direct = known && !looks(&self.of(target));
                let mut at = At::behind(self.item(target, indices, e.span));
                if frees(&self.of(e)) {
                    // Items that own memory are followed one by one, as far as they're known.
                    at.fields.push(match &indices[..] {
                        [i] if direct => match &i.kind {
                            ExprKind::Literal(Literal::Int { value: n, .. }) => format!("[{n}]"),
                            _ => ITEM.into(),
                        },
                        _ => ITEM.into(),
                    });
                }
                return at;
            }
            ExprKind::Unary { op: UnaryOp::Deref, expr } => return At::behind(self.expr(expr)),
            _ => {}
        }
        let v = self.expr(e);
        self.keep(v);
        At::of(v)
    }

    /// What using `e` where it stands looks at: its own spot, or what the view in it sees.
    fn at(&mut self, e: &Expr) -> At {
        let ty = self.of(e);
        if !looks(&ty) {
            return self.spot(e);
        }
        let mut v = self.expr(e);
        for _ in 1..depth(&ty).unwrap_or(1) {
            v = self.open(v, e.span);
        }
        At::behind(v)
    }

    /// A view of the items of a list. The indices are worked out after it, and may free it.
    fn item(&mut self, target: &Expr, indices: &[Expr], span: Span) -> usize {
        let at = self.at(target);
        let inner = !matches!(pointee(self.of(target)), HirType::Array { .. });
        let list = self.view(At { many: true, inner: at.inner || inner, ..at }, span);
        for i in indices {
            self.expr(i);
        }
        self.step(Step::Use(list, "this"), span);
        list
    }

    /// `e`, used as a `want`. `None` is a library function, which looks at what isn't a view.
    fn wanted(&mut self, e: &Expr, want: Option<&HirType>) -> usize {
        let have = self.of(e);
        let mut v;
        if looks(&have) {
            v = self.expr(e);
            let want = want.and_then(|t| depth(t)).unwrap_or(usize::MAX);
            for _ in want.max(1)..depth(&have).unwrap_or(0) {
                v = self.open(v, e.span);
            }
        } else if want.is_some_and(is_view) || (want.is_none() && !have.is_scalar()) {
            let at = self.at(e);
            v = self.view(at, e.span);
        } else {
            v = self.expr(e);
        }
        if let Some(t) = want {
            self.fit(v, t, e.span);
        }
        v
    }

    /// A list used as a slice lends its memory, not the place it is kept in.
    fn fit(&mut self, v: usize, want: &HirType, span: Span) {
        if is_slice(want) {
            self.step(Step::Look(v, At { inner: true, ..At::behind(v) }), span);
        }
    }

    /// Works out `e`, and says in which slot its value is. What it makes belongs to the
    /// innermost scope until someone takes it.
    fn expr(&mut self, e: &Expr) -> usize {
        let around = self.real(e.span);
        let around = std::mem::replace(&mut self.around, around);
        let slot = self.worked_out(e);
        self.around = around;
        slot
    }

    fn worked_out(&mut self, e: &Expr) -> usize {
        let ty = self.of(e);
        let to = self.value(ty.clone());
        if self.gone {
            return to;
        }
        let made = match &e.kind {
            _ if self.unnamed.contains_key(&e.id) => {
                self.unnamed_call(e, to);
                true
            }
            ExprKind::Path(p) => {
                let name = alone(p).unwrap_or("");
                if let Some(at) = self.find(name) {
                    self.step(Step::Load(to, at), e.span);
                } else {
                    self.step(Step::New(to), e.span);
                    if self.fns.contains_key(name) {
                        self.step(Step::Code(to, Code::Fn(name.into())), e.span);
                    }
                }
                false
            }
            ExprKind::FieldAccess { .. } | ExprKind::Unary { op: UnaryOp::Deref, .. } => {
                let at = self.spot(e);
                let table = match &e.kind {
                    ExprKind::FieldAccess { target, .. } => pointee(self.of(target)),
                    _ => HirType::Unit,
                };
                // A column of a table is a view of the table.
                self.step(
                    match table {
                        HirType::SoaTable { .. } => Step::Look(to, At { inner: true, ..at }),
                        _ => Step::Load(to, at),
                    },
                    e.span,
                );
                false
            }
            ExprKind::Unary { op: UnaryOp::Ref | UnaryOp::RefMut, expr } => {
                let at = if depth(&ty).is_some_and(|d| d < 2) { self.at(expr) } else { self.spot(expr) };
                let inner = at.inner || is_slice(&ty);
                self.step(Step::Look(to, At { inner, ..at }), e.span);
                false
            }
            ExprKind::Unary { expr: x, .. } | ExprKind::Cast { expr: x, .. } => {
                let v = self.expr(x);
                self.put(part(to, None), v, false, e.span);
                false
            }
            ExprKind::Index { target, .. } if frees(&ty) && !makes_items(self.of(target)) => {
                let at = self.spot(e);
                self.step(Step::Load(to, at), e.span);
                false
            }
            ExprKind::Index { target, indices } => {
                let list = self.item(target, indices, e.span);
                let made = makes_items(self.of(target));
                if made {
                    self.step(Step::Item(to, list, true), e.span);
                    self.lives_here(to, &ty, e.span);
                } else if indices.iter().any(|i| matches!(i.kind, ExprKind::Range { .. })) {
                    self.step(Step::Look(to, At::behind(list)), e.span);
                } else {
                    self.step(Step::Load(to, At::behind(list)), e.span);
                }
                made
            }
            ExprKind::Binary { op: BinOp::AndAnd | BinOp::OrOr, lhs, rhs } => {
                let skip = self.label();
                self.expr(lhs);
                self.step(Step::Maybe(skip), lhs.span);
                self.within(Scope::default(), rhs.span, |l| _ = l.expr(rhs));
                self.gone = false;
                self.step(Step::Label(skip), rhs.span);
                false
            }
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                let l = self.expr(lhs);
                self.expr(rhs);
                self.step(Step::Use(l, "this"), lhs.span);
                self.step(Step::New(to), e.span);
                let made = matches!(e.kind, ExprKind::Binary { op: BinOp::MatMul, .. });
                if made {
                    self.lives_here(to, &ty, e.span);
                }
                made
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                self.step(Step::New(to), e.span);
                for (i, x) in es.iter().enumerate() {
                    let (field, want) = match &ty {
                        HirType::Tuple(ts) => (Some(i.to_string()), ts.get(i).cloned()),
                        HirType::Array { elem, .. } => {
                            (frees(elem).then(|| format!("[{i}]")), Some((**elem).clone()))
                        }
                        _ => (None, None),
                    };
                    let v = self.expr(x);
                    self.fit(v, &want.unwrap_or(HirType::Unit), x.span);
                    self.moved(x, v);
                    self.put(part(to, field), v, true, x.span);
                }
                true
            }
            ExprKind::Block(b) => {
                self.step(Step::New(to), e.span);
                self.block(b, to);
                true
            }
            ExprKind::Region { name, body, .. } => {
                self.step(Step::New(to), e.span);
                let region = Some((name.clone(), self.slot(name, HirType::Unit, false)));
                let scope = Scope { region, ..Scope::default() };
                self.within(scope, body.span, |l| l.block(body, to));
                self.step(Step::Use(to, "the value handed back"), body.span);
                true
            }
            ExprKind::Alloc { size, in_region, .. } => {
                self.expr(size);
                self.step(Step::New(to), e.span);
                if let Some(r) = self.region(in_region.as_deref()) {
                    self.step(Step::Alloc(to, r, false), e.span);
                }
                false
            }
            ExprKind::TensorNew { dims, args, .. } => {
                dims.iter().for_each(|d| _ = self.expr(d));
                self.step(Step::New(to), e.span);
                let elem = match &ty {
                    HirType::Tensor { elem, .. } => (**elem).clone(),
                    _ => HirType::Unit,
                };
                for a in args {
                    let v = self.expr(&a.value);
                    self.fit(v, &elem, a.value.span);
                    if owns(&elem) {
                        // Every item gets the same memory.
                        self.step(Step::Twice(false), a.value.span);
                    }
                    self.put(part(to, None), v, true, a.value.span);
                }
                self.lives_here(to, &ty, e.span);
                true
            }
            ExprKind::MpsNew { args, length, chi, .. } => {
                self.expr(length);
                self.expr(chi);
                args.iter().for_each(|a| _ = self.expr(&a.value));
                true
            }
            ExprKind::If { .. } => {
                self.step(Step::New(to), e.span);
                self.branches(e, to);
                true
            }
            ExprKind::Match { scrutinee, arms } => {
                let v = self.expr(scrutinee);
                self.moved(scrutinee, v);
                let sty = self.of(scrutinee);
                if is_view(&sty) {
                    self.step(Step::Vague(v), scrutinee.span);
                }
                self.step(Step::New(to), e.span);
                let (before, mut all_gone) = (self.gone, true);
                let end = self.label();
                for (i, a) in arms.iter().enumerate() {
                    let next = self.label();
                    if i + 1 < arms.len() {
                        self.step(Step::Maybe(next), a.span);
                    }
                    self.within(Scope::default(), a.span, |l| {
                        l.bind(&a.pattern, &sty, part(v, None));
                        let r = l.expr(&a.body);
                        l.moved(&a.body, r);
                        l.put(part(to, None), r, false, a.body.span);
                    });
                    self.step(Step::Use(to, "the value handed back"), a.body.span);
                    self.step(Step::Jump(end), a.span);
                    all_gone &= self.gone;
                    self.gone = before;
                    self.step(Step::Label(next), a.span);
                }
                self.step(Step::Label(end), e.span);
                self.gone |= all_gone;
                true
            }
            ExprKind::ParReduce { init, var_id, var, iter, body, .. } => {
                self.expr(init);
                self.each(None, (*var_id, var), iter, body);
                false
            }
            ExprKind::Closure { params, body, .. } => {
                self.closure(e, params, body, to);
                true
            }
            ExprKind::Call { callee, args, in_region } => {
                self.call(e, callee, args, in_region.as_deref(), to);
                true
            }
            ExprKind::TensorContract { terms, .. } => {
                for t in terms {
                    let Some(mut at) = self.find(&t.tensor) else { continue };
                    let mut ty = self.body.slots[at.slot].ty.clone();
                    while let HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } = ty {
                        let v = self.value(OPEN);
                        self.step(Step::Load(v, at), t.span);
                        (at, ty) = (At::behind(v), *inner);
                    }
                    let v = self.view(At { inner: true, ..at }, t.span);
                    self.step(Step::Use(v, "this"), t.span);
                }
                self.step(Step::New(to), e.span);
                self.lives_here(to, &ty, e.span);
                true
            }
            // Every kind stands here by name, so that a new one has to be thought about.
            ExprKind::Literal(_) | ExprKind::Unit | ExprKind::QRegNew { .. } => {
                self.step(Step::New(to), e.span);
                false
            }
        };
        if made && !self.gone && owns(&ty) {
            self.make(to, e.span);
            self.temps.insert(e.id, to);
        }
        to
    }

    /// `if`, walking an `else if` chain in a loop, because a chain can be thousands long.
    fn branches(&mut self, e: &Expr, to: usize) {
        let depth = self.scopes.len();
        let mut scope_spans: Vec<Span> = Vec::new();
        let end = self.label();
        let (mut next, mut all_gone) = (Some(e), true);
        while let Some(ExprKind::If { cond, then_block, else_branch }) = next.map(|x| &x.kind) {
            self.expr(cond);
            let (before, other) = (self.gone, self.label());
            self.step(Step::Maybe(other), cond.span);
            self.block(then_block, to);
            self.step(Step::Jump(end), then_block.span);
            all_gone &= self.gone;
            self.gone = before;
            self.step(Step::Label(other), cond.span);
            next = None;
            match else_branch {
                Some(ElseBranch::If(x)) => {
                    // The condition of an `else if` has a scope of its own, filed under `x.span`.
                    self.scopes.push(Scope::default());
                    scope_spans.push(x.span);
                    next = Some(x);
                }
                Some(ElseBranch::Block(b)) => {
                    self.block(b, to);
                    all_gone &= self.gone;
                }
                None => all_gone = false,
            }
        }
        while self.scopes.len() > depth {
            let sp = scope_spans.pop().unwrap_or(e.span);
            self.leave(self.scopes.len() - 1, sp);
            self.scopes.pop();
        }
        self.gone = false;
        self.step(Step::Label(end), e.span);
        self.gone = all_gone;
    }

    fn region(&self, name: Option<&str>) -> Option<Option<usize>> {
        let mut rs = self.scopes.iter().rev().filter_map(|s| s.region.as_ref());
        let here = rs.find(|r| name.is_none_or(|n| n == r.0)).map(|r| Some(r.1));
        let outside = self.of_caller.as_deref().filter(|r| name.is_none_or(|n| n == *r));
        here.or(outside.map(|_| None))
    }

    /// The build puts the memory of a new tensor in the innermost region, which can be the
    /// caller's, if the type doesn't say otherwise. A value it copies goes there part by part.
    fn lives_here(&mut self, to: usize, ty: &HirType, span: Span) {
        let there = match ty {
            HirType::Tensor { region, .. } => region.is_none_or(|r| r != 0),
            HirType::Struct { .. } | HirType::Tuple(_) | HirType::Enum { .. } | HirType::Array { .. } => {
                owns(ty)
            }
            _ => false,
        };
        if let (Some(r), true) = (self.region(None), there) {
            self.step(Step::Alloc(to, r, true), span);
        }
    }

    /// Takes over what it caught. Its body is a function of its own, and gets that first.
    fn closure(&mut self, e: &Expr, params: &[ClosureParam], body: &Expr, to: usize) {
        self.step(Step::New(to), e.span);
        let caught = self.captures.get(&e.id).map(|c| c.captured.clone()).unwrap_or_default();
        let mut inside = Body { caught: caught.len(), span: body.span, ..Body::default() };
        let mut scope = Scope::default();
        for (i, (_, name, _)) in caught.iter().enumerate() {
            let Some(at) = self.find(name) else { continue };
            let mut new = self.body.slots[at.slot].clone();
            let v = self.value(new.ty.clone());
            self.step(Step::Load(v, at.clone()), e.span);
            if new.owned && !at.behind {
                self.step(Step::Move(part(at.slot, None), v), e.span);
            } else if owns(&new.ty) {
                // The closure frees what it caught, and so does whoever owns it now.
                self.step_hint(Step::Twice(false), e.span, MarkHint::TwiceSource(at.clone()));
            }
            self.put(part(to, Some(format!("|{i}"))), v, true, e.span);
            new.caught = true;
            new.lent = false;
            inside.params.push(i);
            inside.slots.push(new);
            scope.slots.push(i);
            scope.names.push((name.clone(), At::of(i)));
        }
        // Closures inside this one come after it, as the build numbers them.
        let at = self.out.len();
        self.out.push(Body::default());
        self.step(Step::Code(to, Code::Closure(at)), e.span);
        // The build keeps what a large closure caught in the region it is made in.
        if self.captures.get(&e.id).is_some_and(|c| c.region_bound.is_some()) {
            if let Some(r) = self.region(None) {
                self.step(Step::Alloc(to, r, true), e.span);
            }
        }
        let scopes = std::mem::replace(&mut self.scopes, vec![scope]);
        let outer = std::mem::replace(&mut self.body, inside);
        let ret = self.ret;
        // The build doesn't hand the caller's region on to it.
        let of_caller = self.of_caller.take();
        for p in params {
            let ty = self.ty(p.id);
            let slot = self.name(&p.name, ty, true, p.span);
            self.body.params.push(slot);
        }
        self.ret = self.value(OPEN);
        let v = self.expr(body);
        self.moved(body, v);
        self.put(part(self.ret, None), v, false, body.span);
        self.hand_back(body.span, body.span);
        self.gone = false;
        self.ret = ret;
        self.of_caller = of_caller;
        self.out[at] = std::mem::replace(&mut self.body, outer);
        self.scopes = scopes;
    }

    /// What runs without its name in the source. Whatever it is written as, it gets the parts
    /// of the expression in the order they stand there.
    fn unnamed_call(&mut self, e: &Expr, to: usize) {
        let (first, more, in_region): (&Expr, Vec<&Expr>, _) = match &e.kind {
            ExprKind::Call { callee, args, in_region } => match &callee.kind {
                ExprKind::FieldAccess { target, .. } => {
                    (target, args.iter().map(|a| &a.value).collect(), in_region.as_deref())
                }
                _ => (callee, args.iter().map(|a| &a.value).collect(), in_region.as_deref()),
            },
            ExprKind::Index { target, indices } => match &indices[..] {
                // `x[a..b]` hands `slice` both ends.
                [Expr { kind: ExprKind::Range { start, end, .. }, .. }] => (target, vec![start, end], None),
                _ => (target, indices.iter().collect(), None),
            },
            ExprKind::Binary { lhs, rhs, .. } => (lhs, vec![rhs], None),
            ExprKind::Unary { expr, .. } => (expr, vec![], None),
            _ => return,
        };
        // Without its body here the call isn't listed, and the build refuses the program.
        let Some(f) = self.unnamed.get(&e.id).and_then(|n| self.fns.get(n)).copied() else { return };
        // In a message a method goes by the name it was called with.
        let said = f.sig.name.rsplit_once("__").map_or(f.sig.name.as_str(), |n| n.1);
        self.call_phase(e, (f, said), std::iter::once(first).chain(more), in_region, to);
    }

    /// A function written in Phase runs. Every way to call one ends here.
    fn call_phase<'e>(
        &mut self,
        e: &Expr,
        (f, said): (&FnDecl, &str),
        args: impl Iterator<Item = &'e Expr>,
        in_region: Option<&str>,
        to: usize,
    ) {
        let name = &f.sig.name;
        self.step(Step::New(to), e.span);
        let mut given = Vec::new();
        for (i, a) in args.enumerate() {
            let want = f.sig.params.get(i).map_or(OPEN, |p| self.ty(p.id));
            let v = self.wanted(a, Some(&want));
            if !is_view(&want) {
                self.moved(a, v);
            }
            given.push(Given { slot: v, ty: self.of(a), span: a.span });
        }
        self.step(Step::Call(Some(name.clone())), e.span);
        let region = self.region(in_region);
        let what = What::Known(name.clone());
        self.step(Step::Run(Run { to, name: said.into(), what, given, region }), e.span);
    }

    fn call(&mut self, e: &Expr, callee: &Expr, args: &[Arg], in_region: Option<&str>, to: usize) {
        let path: &[String] = match &callee.kind {
            ExprKind::Path(p) => &p.segments,
            _ => &[],
        };
        let name = path.last().map_or("", String::as_str);
        // The build looks for a function first, also when a variable has the same name.
        if let Some(f) = self.fns.get(name).copied().filter(|_| path.len() == 1) {
            return self.call_phase(e, (f, name), args.iter().map(|a| &a.value), in_region, to);
        }
        let of_enum = path.len() > 1 && self.makers.contains_key(path[path.len() - 2].as_str());
        let builtin_variant = path.len() == 1
            && matches!(name, "Some" | "None" | "Ok" | "Err")
            && matches!(self.of(e), HirType::Enum { .. });
        let maker = of_enum || builtin_variant || self.makers.contains_key(name);
        let wants: Option<Vec<HirType>> = match self.of(callee) {
            HirType::Fn { params, .. } if !maker => Some(params),
            _ => None,
        };
        let mut what = What::Builtin;
        let mut target = None;
        if wants.is_some() {
            let at = match &callee.kind {
                ExprKind::FieldAccess { .. } | ExprKind::Path(_) => self.spot(callee),
                _ => At::of(self.expr(callee)),
            };
            let v = self.value(self.of(callee));
            self.step(Step::Load(v, at.clone()), callee.span);
            what = What::Value(v, at);
        } else if let ExprKind::FieldAccess { target: x, .. } = &callee.kind {
            let ty = self.of(x);
            let at = self.at(x);
            target = Some(Given { slot: self.view(at, x.span), ty, span: x.span });
        } else if path.is_empty() {
            self.expr(callee);
        }
        self.step(Step::New(to), e.span);
        let builtin = path.len() == 1 && wants.is_none();
        if builtin && name == "format" {
            return self.format(e, args, to);
        }
        if name == "drop" {
            for a in args {
                let whole = matches!(a.value.kind, ExprKind::Path(_));
                if let Some(p) = self.place(&a.value).filter(|_| whole) {
                    let at = At { fields: p.fields.clone(), ..At::of(p.slot) };
                    self.step(Step::Free(p.clone()), e.span);
                    self.step_hint(Step::Spend(at.clone(), name.into()), e.span, MarkHint::Spent(at));
                    continue;
                }
                let v = self.expr(&a.value);
                self.moved(&a.value, v);
                let target_at = self
                    .place(&a.value)
                    .map(|p| At { fields: p.fields, ..At::of(p.slot) })
                    .unwrap_or_else(|| At::of(v));
                if owns(&self.of(&a.value)) {
                    self.step_hint(Step::FreeBehind, e.span, MarkHint::FreeBehind(target_at.clone()));
                }
                self.step_hint(Step::Spend(target_at.clone(), name.into()), e.span, MarkHint::Spent(target_at));
            }
            return;
        }
        let ty = self.of(e);
        // Each part of what a struct or a variant is made from: its name and type.
        let parts: Vec<(String, HirType)> = match &ty {
            HirType::Struct { fields, .. } => {
                fields.iter().map(|f| (f.0.clone(), f.1.clone())).collect()
            }
            HirType::Enum { variants, .. } => {
                let of = variants.iter().find(|v| v.0 == name).into_iter();
                let all = of.flat_map(|v| v.1.iter().enumerate());
                all.map(|(i, t)| (format!("{name}#{i}"), t.clone())).collect()
            }
            _ => vec![],
        };
        let mut given = Vec::new();
        for (i, a) in args.iter().enumerate() {
            let field = parts.iter().position(|p| Some(&p.0) == a.name.as_ref()).unwrap_or(i);
            let field = if maker { parts.get(field) } else { None };
            let want = match &wants {
                Some(ts) => Some(ts.get(i).cloned().unwrap_or(OPEN)),
                None if maker => Some(field.map_or(OPEN, |f| f.1.clone())),
                None => None,
            };
            let v = self.wanted(&a.value, want.as_ref());
            if want.is_some_and(|t| maker || !is_view(&t)) {
                self.moved(&a.value, v);
            }
            if maker {
                self.put(part(to, field.map(|f| f.0.clone())), v, true, a.value.span);
            }
            given.push(Given { slot: v, ty: self.of(&a.value), span: a.value.span });
        }
        if maker {
            return;
        }
        if wants.is_some() {
            self.step(Step::Call(None), e.span);
        }
        given.extend(target);
        let region = self.region(in_region);
        let table = matches!(ty, HirType::SoaTable { .. });
        let home = if table { region.filter(|_| in_region.is_some()) } else { None };
        self.step(Step::Run(Run { to, name: name.into(), what, given, region }), e.span);
        // Packed weights have an allocator of their own, in or out of a region.
        if wants.is_none() && !name.starts_with("bitnet_pack") {
            self.lives_here(to, &ty, e.span);
        }
        if let Some(r) = home {
            self.step(Step::Alloc(to, r, true), e.span);
        }
        // `stop("why")` ends the program, so nothing after it is done or freed.
        self.gone |= builtin && matches!(name, "stop" | "__phase_std_stop");
    }

    /// `format("{a} and {b}")` (`emit_format`). A call in the braces may change what an earlier
    /// value looks at, so the text so far is copied into an unnamed value before the call runs.
    fn format(&mut self, e: &Expr, args: &[Arg], to: usize) {
        let ty = self.of(e);
        let mut pieces: Vec<Given> = Vec::new();
        let join = |l: &mut Self, to: usize, given: Vec<Given>| {
            let what = What::Builtin;
            l.step(Step::Run(Run { to, name: "format".into(), what, given, region: None }), e.span);
            l.lives_here(to, &ty, e.span);
        };
        let template = match args.first().map(|a| &a.value.kind) {
            Some(ExprKind::Literal(Literal::Str(text))) => fmt_spec::parse_template(text).unwrap_or_default(),
            _ => vec![],
        };
        // Whether a fixed text stands before each value.
        let mut after_text = vec![false; usize::from(template.is_empty())];
        let mut text_before = false;
        for part in &template {
            match part {
                fmt_spec::TemplatePart::Literal(text) => text_before |= !text.is_empty(),
                fmt_spec::TemplatePart::Slot(_) => after_text.push(std::mem::take(&mut text_before)),
            }
        }
        let values = args.iter().skip(usize::from(!template.is_empty()));
        for (Arg { value: a, .. }, after_text) in values.zip(after_text) {
            if (after_text || !pieces.is_empty()) && !a.only_reads() {
                let so_far = self.slot("tmp", ty.clone(), false);
                self.step(Step::New(so_far), e.span);
                join(self, so_far, std::mem::take(&mut pieces));
                if !self.gone {
                    self.make(so_far, e.span);
                }
                pieces.push(Given { slot: so_far, ty: ty.clone(), span: e.span });
            }
            pieces.push(Given { slot: self.expr(a), ty: self.of(a), span: a.span });
        }
        join(self, to, pieces);
    }
}

/// Where each value is moved and freed, partitioned per body.
pub fn marks(bodies: &[Body]) -> Marks {
    let mut out = Marks::new();
    for b in bodies {
        let key = mark_body_key(b.name.as_deref(), b.span);
        let entry = out.entry(key).or_default();
        for (idx, (step, span)) in b.steps.iter().enumerate() {
            let hint = b.hints.get(&idx);
            let mut m = Mark {
                kind: MarkKind::Moved,
                name: None,
                born: (span.start, span.end),
                fields: Vec::new(),
                source_name: None,
                source_born: None,
                open: false,
                behind: false,
                region: None,
            };
            match step {
                Step::Move(p, _) => {
                    let slot = &b.slots[p.slot];
                    m.kind = MarkKind::Moved;
                    m.name = slot.named.then(|| slot.name.clone());
                    m.born = (slot.born.start, slot.born.end);
                    m.fields = p.fields.clone();
                }
                Step::Free(p) => {
                    let slot = &b.slots[p.slot];
                    m.kind = MarkKind::Freed;
                    m.name = slot.named.then(|| slot.name.clone());
                    m.born = (slot.born.start, slot.born.end);
                    m.fields = p.fields.clone();
                }
                Step::FreeBehind => {
                    m.kind = MarkKind::Freed;
                    m.behind = true;
                    if let Some(MarkHint::FreeBehind(at)) = hint {
                        let slot = &b.slots[at.slot];
                        m.name = slot.named.then(|| slot.name.clone());
                        if slot.named || slot.born != Span::default() {
                            m.born = (slot.born.start, slot.born.end);
                        }
                        m.fields = at.fields.clone();
                    }
                }
                Step::Spend(at, _) => {
                    let slot = &b.slots[at.slot];
                    m.kind = MarkKind::Spent;
                    m.name = slot.named.then(|| slot.name.clone());
                    m.born = (slot.born.start, slot.born.end);
                    m.fields = at.fields.clone();
                }
                Step::Twice(open) => {
                    m.kind = MarkKind::Twice;
                    m.open = *open;
                    if let Some(MarkHint::TwiceSource(at)) = hint {
                        let slot = &b.slots[at.slot];
                        m.source_name = slot.named.then(|| slot.name.clone());
                        m.source_born = Some((slot.born.start, slot.born.end));
                        m.fields = at.fields.clone();
                    }
                }
                Step::Close => {
                    m.kind = MarkKind::Closed;
                    if let Some(MarkHint::Close(rname)) = hint {
                        m.region = Some(rname.clone());
                    }
                }
                _ => continue,
            }
            entry.entry((span.start, span.end)).or_default().push(m);
        }
    }
    out
}

/// Which functions written in Phase each of them runs or hands on, all closures under `|`. The
/// build is held against this, so what it runs and the check never saw is refused.
pub fn calls(bodies: &[Body]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for b in bodies {
        let to = out.entry(b.name.clone().unwrap_or_else(|| "|".into())).or_default();
        for (s, _) in &b.steps {
            if let Step::Call(Some(f)) | Step::Code(_, Code::Fn(f)) = s {
                to.insert(f.clone());
            }
        }
    }
    out
}

impl Body {
    /// One line in the words of the built code: `+x` x is made, `>x` moved, `-x` freed, `!`
    /// something without a slot is freed, `f()` a call, `]` a region closes. The parts of a
    /// value have flags of their own there, so they are listed too.
    pub fn show(&self) -> String {
        let mut out = vec![self.name.clone().unwrap_or_else(|| "|".into()) + ":"];
        for (s, _) in &self.steps {
            let (sign, p) = match s {
                Step::Make(p) => ('+', p),
                Step::Move(p, _) => ('>', p),
                Step::Free(p) => ('-', p),
                Step::FreeBehind => {
                    out.push("!".into());
                    continue;
                }
                Step::Call(f) => {
                    out.push(format!("{}()", f.as_deref().unwrap_or("|")));
                    continue;
                }
                Step::Close => {
                    out.push("]".into());
                    continue;
                }
                _ => continue,
            };
            let (slot, mut ty) = (&self.slots[p.slot], &self.slots[p.slot].ty);
            let mut name = slot.name.clone();
            for f in &p.fields {
                name = format!("{name}_{f}");
                if let HirType::Struct { fields, .. } = ty {
                    ty = fields.iter().find(|x| x.0 == *f).map_or(ty, |x| &x.1);
                }
            }
            flags(sign, &name, ty, slot.caught, &mut out);
        }
        out.join(" ")
    }
}

fn flags(sign: char, name: &str, ty: &HirType, caught: bool, out: &mut Vec<String>) {
    out.push(format!("{sign}{}", if caught { "cap_actp" } else { name }));
    let mut parts: Vec<(String, &HirType)> = match ty {
        HirType::Tuple(ts) => {
            ts.iter().enumerate().map(|(i, t)| (format!("{name}_t{i}"), t)).collect()
        }
        HirType::Struct { fields, .. } => {
            fields.iter().map(|f| (format!("{name}_{}", f.0), &f.1)).collect()
        }
        _ => return,
    };
    if sign == '-' {
        parts.reverse();
    }
    for (n, t) in parts {
        if owns(t) {
            flags(sign, &n, t, caught, out);
        }
    }
}
