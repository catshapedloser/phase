//! Checks that wait until every type is known: a list position is a whole number, a condition is
//! yes or no, a cast makes sense, and what is stored has the kind of type the place was made for.
//!
//! While the checker walks a program, some types are still open (`let n = 1`). So each place only
//! notes what has to hold, and `check_fits` looks at all the notes once the types are settled.

use super::*;

pub(crate) enum Must {
    /// Picks an item of a list, so a whole number. The id is the whole `list[position]`: a type may
    /// bring its own indexing, and that takes what it likes.
    Position(NodeId),
    /// How long a text is, so a whole number. Which one is open until something uses it.
    Length,
    /// Decides something, so `bool`.
    YesNo(&'static str),
    CastTo(HirType),
    /// What `copy T` stands for in a call. The function may use it twice, so it can't own memory.
    Copies(String, HirType),
    /// Every other item has the kind of the first.
    LikeFirst(NodeId),
    /// The same for a whole number written without a type, which can stand for a fraction.
    BareLikeFirst(NodeId),
    /// Fills a new list, whose id this is.
    Fills(NodeId),
    /// Stored through this reference.
    ThroughRef(HirType),
    /// The value of a constant with this type.
    Const(HirType),
}

/// Types that never stand in for each other. None: this check has no say.
fn kind(ty: &HirType) -> Option<&'static str> {
    Some(match ty {
        HirType::Bool => "yes or no",
        HirType::Int(_) | HirType::UInt(_) => "a whole number",
        HirType::Float(_) => "a number with a fraction",
        HirType::Str => "text",
        HirType::Char => "a character",
        HirType::Struct { .. } => "a struct",
        HirType::Tuple(_) => "a tuple",
        HirType::Enum { .. } => "an enum",
        _ => return None,
    })
}

/// Not settled, or a name this check can't look behind.
fn open(ty: &HirType) -> bool {
    matches!(ty, HirType::Infer(_) | HirType::Never | HirType::Named(_))
}

fn differ(a: &HirType, b: &HirType) -> bool {
    match (a, b) {
        (HirType::Array { elem: a, len: m }, HirType::Array { elem: b, len: n }) => {
            matches!((m, n), (Some(m), Some(n)) if m != n) || differ(a, b)
        }
        (HirType::Tuple(a), HirType::Tuple(b)) => a.len() != b.len() || a.iter().zip(b).any(|(a, b)| differ(a, b)),
        (HirType::Struct { name: a, .. }, HirType::Struct { name: b, .. }) => a != b,
        _ => matches!((kind(a), kind(b)), (Some(a), Some(b)) if a != b),
    }
}

/// Whole numbers written without a type: `2`, `-3`, and a list of them.
fn bare(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Literal(Literal::Int { suffix: None, .. }) => true,
        ExprKind::Unary { op: UnaryOp::Neg, expr } => bare(expr),
        ExprKind::Array(items) => !items.is_empty() && items.iter().all(bare),
        _ => false,
    }
}

/// Whole numbers where fractions go, or a list of them that is as long.
fn widens(to: &HirType, from: &HirType) -> bool {
    match (to, from) {
        (HirType::Float(_), HirType::Int(_) | HirType::UInt(_)) => true,
        (HirType::Array { elem: a, len: m }, HirType::Array { elem: b, len: n }) => m == n && widens(a, b),
        _ => false,
    }
}

impl Checker {
    pub(crate) fn must(&mut self, must: Must, e: &Expr) {
        self.later.push((must, e.id, e.span));
    }

    /// Notes what the open types of a function were filled in with.
    pub(crate) fn note_copies(&mut self, f: &FnSigInfo, with: &HashMap<String, HirType>, id: NodeId, span: Span) {
        for (name, ..) in f.type_params.iter().filter(|t| t.1 == Mode::Copy) {
            if let Some(ty) = with.get(name) {
                self.later.push((Must::Copies(name.clone(), ty.clone()), id, span));
            }
        }
    }

    /// The type of a field on something that has no fields. Only the length of a text has a say.
    pub(crate) fn no_field(&mut self, on: &HirType, field: &str, e: &Expr) -> HirType {
        let mut on = self.resolve_infer(on);
        while let HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } = on {
            on = self.resolve_infer(&inner);
        }
        if field == "len" && on == HirType::Str {
            self.must(Must::Length, e);
            return self.fresh_infer();
        }
        let is_tuple_idx =
            matches!(&on, HirType::Tuple(_)) && !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit());
        let is_tensor_meta = matches!(&on, HirType::Tensor { .. })
            && matches!(field, "len" | "rank" | "shape" | "ndim");
        let is_ref_or_slice_len = matches!(
            &on,
            HirType::Array { .. } | HirType::Slice { .. } | HirType::RefSlice { .. }
        ) && field == "len";
        let no_fields = matches!(
            &on,
            HirType::Unit
                | HirType::Bool
                | HirType::Int(_)
                | HirType::UInt(_)
                | HirType::Float(_)
                | HirType::Bit1
                | HirType::Trit2
                | HirType::Str
                | HirType::Char
                | HirType::QBit
                | HirType::QReg { .. }
                | HirType::Array { .. }
                | HirType::Slice { .. }
                | HirType::RefSlice { .. }
                | HirType::Tensor { .. }
                | HirType::Mps { .. }
                | HirType::Enum { .. }
                | HirType::Tuple(_)
                | HirType::Fn { .. }
                | HirType::TypeParam { .. }
                | HirType::Range { .. }
        );
        if no_fields && !is_tuple_idx && !is_tensor_meta && !is_ref_or_slice_len {
            self.diag(
                "E_UNKNOWN_FIELD",
                format!("no field `{field}` on type `{on}`"),
                e.span,
                Some(e.id),
            );
        }
        self.fresh_infer()
    }

    /// Notes what the parts of one expression have to be.
    pub(crate) fn note_fits(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Index { indices, .. } => {
                for i in indices {
                    self.must(Must::Position(e.id), i);
                }
            }
            ExprKind::If { cond, .. } => self.must(Must::YesNo("`if`"), cond),
            ExprKind::Call { callee, args, .. } => {
                if matches!(&callee.kind, ExprKind::Path(p) if p.segments.len() == 1 && p.segments[0] == "assert") {
                    if let Some(a) = args.first() {
                        self.must(Must::YesNo("`assert`"), &a.value);
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                if arms.iter().any(|a| matches!(a.pattern.kind, PatternKind::Bool(_))) {
                    self.must(Must::YesNo("a `true` or `false` arm"), scrutinee);
                }
            }
            ExprKind::Array(items) => {
                for i in items.iter().skip(1) {
                    // `[1.5, 2, -3]`: the build writes the whole numbers as fractions.
                    self.must(if bare(i) { Must::BareLikeFirst(items[0].id) } else { Must::LikeFirst(items[0].id) }, i);
                }
            }
            ExprKind::TensorNew { args, .. } if args.len() == 1 => self.must(Must::Fills(e.id), &args[0].value),
            _ => {}
        }
    }

    pub(crate) fn check_fits(&mut self) {
        let mut seen = HashSet::new();
        for (must, id, span) in std::mem::take(&mut self.later) {
            let Some(ty) = self.node_types.get(&id).map(|t| self.resolve_infer(t)) else { continue };
            let wrong = match &must {
                Must::Position(whole) => {
                    let part = match &ty {
                        HirType::Range { elem, .. } => self.resolve_infer(elem),
                        _ => ty.clone(),
                    };
                    let whole_number = matches!(part, HirType::Int(_) | HirType::UInt(_)) || open(&part);
                    (!whole_number && !self.resolved_index_calls.contains_key(&whole))
                        .then(|| format!("a position in a list has to be a whole number, got `{part}`"))
                }
                Must::Length => (!matches!(ty, HirType::Int(_) | HirType::UInt(_)) && !open(&ty))
                    .then(|| format!("the length of a text is a whole number, and this uses it as `{ty}`")),
                Must::YesNo(what) => (ty != HirType::Bool && !open(&ty))
                    .then(|| format!("{what} needs a yes or no (`bool`), got `{ty}`. Compare it with something, like `x != 0`")),
                Must::CastTo(to) => {
                    let to = self.resolve_infer(&to);
                    let number = |t: &HirType| matches!(t, HirType::Int(_) | HirType::UInt(_) | HirType::Float(_) | HirType::Bool);
                    let whole = |t: &HirType| {
                        matches!(
                            t,
                            HirType::Struct { .. } | HirType::Tuple(_) | HirType::Ref { .. } | HirType::MutRef { .. }
                                | HirType::Array { .. } | HirType::Tensor { .. } | HirType::Fn { .. }
                        )
                    };
                    let bad = (number(&ty) && whole(&to))
                        || (whole(&ty) && number(&to))
                        // `text as usize` is where the text lies
                        || (ty == HirType::Str && number(&to) && to != HirType::UInt(64))
                        || (matches!(ty, HirType::Array { .. }) && to == HirType::Str)
                        || (matches!((&ty, &to), (HirType::Struct { .. } | HirType::Enum { .. }, HirType::Struct { .. })) && ty != to)
                        || matches!((&ty, &to), (HirType::Float(_), HirType::Ptr { .. }) | (HirType::Ptr { .. }, HirType::Float(_)));
                    bad.then(|| format!("`{ty}` can't be turned into `{to}` with `as`"))
                }
                Must::Copies(name, with) => {
                    let with = self.resolve_infer(&with);
                    (with.mode() != Mode::Copy && !open(&with)).then(|| {
                        format!("`copy {name}` takes values that can be used twice, and `{with}` can't. Hand over a `&` to it, or a `dup`")
                    })
                }
                Must::Fills(list) => match self.node_types.get(&list).map(|t| self.resolve_infer(t)) {
                    Some(HirType::Tensor { elem, .. }) => {
                        let elem = self.resolve_infer(&elem);
                        let whole = matches!(elem, HirType::Int(_) | HirType::UInt(_));
                        match ty {
                            HirType::Float(_) if whole => Some(format!("this list holds `{elem}`, and `{ty}` would lose its fraction")),
                            HirType::Str | HirType::Struct { .. } | HirType::Tuple(_) | HirType::TypeParam { .. } if whole || matches!(elem, HirType::Float(_)) => {
                                Some(format!("type mismatch: expected `{elem}`, got `{ty}`"))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                },
                Must::LikeFirst(first) | Must::BareLikeFirst(first) => self.node_types.get(&first).map(|t| self.resolve_infer(t)).and_then(|f| {
                    let fine = matches!(must, Must::BareLikeFirst(_)) && widens(&f, &ty);
                    // `[1, x]` with an `x: T`, which can be anything. `[x, 0]` stays fine.
                    let unknown = kind(&f).is_some() && matches!(ty, HirType::TypeParam { .. });
                    (!fine && (unknown || differ(&f, &ty))).then(|| format!("a list holds one type: the first item is `{f}`, this one is `{ty}`"))
                }),
                Must::ThroughRef(_) | Must::Const(_) => {
                    let (want, got) = match &must {
                        Must::Const(want) => (Some(self.resolve_infer(want)), ty),
                        Must::ThroughRef(got) => (
                            match ty {
                                HirType::MutRef { inner, .. } => Some(self.resolve_infer(&inner)),
                                _ => None,
                            },
                            self.resolve_infer(got),
                        ),
                        _ => unreachable!(),
                    };
                    want.and_then(|w| {
                        differ(&w, &got).then(|| format!("type mismatch: expected `{w}`, got `{got}`"))
                    })
                }
            };
            if let Some(said) = wrong {
                if seen.insert(id) && !self.diags.iter().any(|d| d.node_id == Some(id)) {
                    self.diag("E_TYPE_MISMATCH", said, span, Some(id));
                }
            }
        }
    }
}
