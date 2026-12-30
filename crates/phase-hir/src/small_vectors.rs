//! A `copy struct` whose fields are all the same kind of float is a small vector, such as a colour or
//! a direction: `+ - * /` work field by field, and a plain number on either side reaches every field.
//! A struct with its own `impl Add` never gets here, the parser has already turned that into a call.
use super::*;

impl Checker {
    /// What `vector op vector`, `vector op number` and `number op vector` give, or `None`.
    pub(super) fn small_vector_result(&self, l: &HirType, r: &HirType) -> Option<HirType> {
        match (self.lane_of(l), self.lane_of(r)) {
            (Some(_), Some(_)) => self.types_structurally_compatible(l, r).then(|| l.clone()),
            (Some(w), None) => (*r == HirType::Float(w)).then(|| l.clone()),
            (None, Some(w)) => (*l == HirType::Float(w)).then(|| r.clone()),
            (None, None) => None,
        }
    }

    /// `x += v` with a number `x` and a vector `v` would leave a vector where a number has to be.
    pub(super) fn check_step_keeps_kind(&mut self, place: &HirType, out: &HirType, span: Span, id: NodeId) {
        let out = self.resolve_infer(out);
        if self.lane_of(&out).is_some() {
            self.check_types_compatible(place, &out, span, id);
        }
    }

    fn lane_of(&self, t: &HirType) -> Option<u16> {
        let HirType::Struct { mode: Mode::Copy, fields, .. } = self.resolve_type_alias(t) else {
            return None;
        };
        let mut lanes = fields.iter().map(|(_, t, _)| match self.resolve_type_alias(t) {
            HirType::Float(w) => Some(w),
            _ => None,
        });
        let first = lanes.next()??;
        lanes.all(|w| w == Some(first)).then_some(first)
    }
}
