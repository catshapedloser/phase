//! What the checker knows about each name, with a way to find the facts that speak of a name.
//!
//! A new `let` or an assignment has to forget every fact that mentions that name. Reading all the
//! facts to find those few made one long function cost the square of its length. `Facts` notes, as
//! each fact goes in, which names it speaks of, so forgetting looks only at the facts that can match.
//!
//! The notes may list too much (a fact that is gone by now), never too little: the map can only
//! change through the methods here, and each one that adds text notes it first. Whoever looks up a
//! name still puts the full question to every fact it gets.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::rc::Rc;

/// A value that branches share until one of them changes it. A clone costs nothing; the first change
/// after it makes the copy.
#[derive(Debug, Default)]
pub(super) struct Shared<T>(Rc<T>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<T> From<T> for Shared<T> {
    fn from(value: T) -> Self {
        Self(Rc::new(value))
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Clone> DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        Rc::make_mut(&mut self.0)
    }
}

impl<'a, T> IntoIterator for &'a Shared<T>
where
    &'a T: IntoIterator,
{
    type Item = <&'a T as IntoIterator>::Item;
    type IntoIter = <&'a T as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        (&*self.0).into_iter()
    }
}

/// name -> the keys of the facts that ever spoke of it, in this function.
type Notes = Rc<RefCell<HashMap<String, HashSet<Rc<str>>>>>;

/// The texts a fact holds besides its key.
pub(super) trait FactTexts {
    fn each_text(&self, see: &mut dyn FnMut(&str));
}

/// A fact that can lose some of its texts and keep the rest.
pub(super) trait ManyTexts: FactTexts {
    fn keep_texts(&mut self, keep: &dyn Fn(&str) -> bool);
}

impl FactTexts for String {
    fn each_text(&self, see: &mut dyn FnMut(&str)) {
        see(self);
    }
}

impl FactTexts for Vec<String> {
    fn each_text(&self, see: &mut dyn FnMut(&str)) {
        self.iter().for_each(|t| see(t));
    }
}

impl ManyTexts for Vec<String> {
    fn keep_texts(&mut self, keep: &dyn Fn(&str) -> bool) {
        self.retain(|t| keep(t));
    }
}

impl FactTexts for HashSet<String> {
    fn each_text(&self, see: &mut dyn FnMut(&str)) {
        self.iter().for_each(|t| see(t));
    }
}

impl ManyTexts for HashSet<String> {
    fn keep_texts(&mut self, keep: &dyn Fn(&str) -> bool) {
        self.retain(|t| keep(t));
    }
}

/// Reads like the map inside it. A clone is a branch of the same function and shares the notes.
#[derive(Debug, Clone)]
pub(super) struct Facts<V> {
    map: Shared<HashMap<String, V>>,
    notes: Notes,
}

impl<V> Default for Facts<V> {
    fn default() -> Self {
        Self {
            map: Shared::from(HashMap::new()),
            notes: Notes::default(),
        }
    }
}

impl<V> Deref for Facts<V> {
    type Target = HashMap<String, V>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<'a, V> IntoIterator for &'a Facts<V> {
    type Item = (&'a String, &'a V);
    type IntoIter = std::collections::hash_map::Iter<'a, String, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

/// The words of `text`, split the way every question about a name splits it.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
}

fn is_one_word(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn note(notes: &Notes, key: &str, text: &str) {
    let mut notes = notes.borrow_mut();
    for word in words(text) {
        if !notes.contains_key(word) {
            notes.insert(word.to_string(), HashSet::new());
        }
        if let Some(keys) = notes.get_mut(word) {
            if !keys.contains(key) {
                keys.insert(Rc::from(key));
            }
        }
    }
}

impl<V: Clone> Facts<V> {
    pub(super) fn remove(&mut self, key: &str) {
        if self.map.contains_key(key) {
            self.map.remove(key);
        }
    }
}

impl<V> Facts<V> {
    /// The keys of all facts that can speak of `name`, and maybe some that don't. When the notes
    /// can't say, or reading every fact is less work, that is every key.
    pub(super) fn keys_about(&self, name: &str) -> Vec<String> {
        if self.map.is_empty() {
            return Vec::new();
        }
        if is_one_word(name) {
            let notes = self.notes.borrow();
            let Some(keys) = notes.get(name) else {
                return Vec::new();
            };
            if keys.len() < self.map.len() {
                return keys
                    .iter()
                    .filter(|k| self.map.contains_key(&***k))
                    .map(|k| k.to_string())
                    .collect();
            }
        }
        self.map.keys().cloned().collect()
    }
}

impl<V: FactTexts + Clone> Facts<V> {
    /// What two branches agree on. `map` is made only of keys and texts from `a` and `b`, so when
    /// both share their notes there is nothing new to note.
    pub(super) fn joined(a: &Self, b: &Self, map: HashMap<String, V>) -> Self {
        if Rc::ptr_eq(&a.notes, &b.notes) {
            return Self {
                map: map.into(),
                notes: Rc::clone(&a.notes),
            };
        }
        let mut out = Self::default();
        for (k, v) in map {
            out.insert(k, v);
        }
        out
    }

    /// Puts `texts` in place of what was known under `key`.
    pub(super) fn insert(&mut self, key: String, texts: V) {
        note(&self.notes, &key, &key);
        texts.each_text(&mut |t| note(&self.notes, &key, t));
        self.map.insert(key, texts);
    }
}

impl<V: ManyTexts + Clone> Facts<V> {
    /// Drops every text about `name` that `speaks_of` says speaks of it. Keys stay, even with
    /// nothing left under them.
    pub(super) fn drop_texts_about(&mut self, name: &str, speaks_of: impl Fn(&str, &str) -> bool) {
        for key in self.keys_about(name) {
            let mut found = false;
            if let Some(texts) = self.map.get(&key) {
                texts.each_text(&mut |t| found |= speaks_of(t, name));
            }
            // Only a real change may make a branch copy the map it shares.
            if found && let Some(texts) = self.map.get_mut(&key) {
                texts.keep_texts(&|t| !speaks_of(t, name));
            }
        }
    }
}

impl Facts<HashSet<String>> {
    /// Drops every fact whose key or text speaks of `name`, and keys with nothing left.
    pub(super) fn forget(&mut self, name: &str, speaks_of: impl Fn(&str, &str) -> bool) {
        for key in self.keys_about(name) {
            let Some(texts) = self.map.get(&key) else {
                continue;
            };
            if speaks_of(&key, name) || texts.iter().all(|t| speaks_of(t, name)) {
                self.map.remove(&key);
            } else if texts.iter().any(|t| speaks_of(t, name))
                && let Some(texts) = self.map.get_mut(&key)
            {
                texts.retain(|t| !speaks_of(t, name));
            }
        }
    }
}

impl<V: ManyTexts + Clone + Default + Extend<String>> Facts<V> {
    /// One more text under `key`, next to what is there.
    pub(super) fn add(&mut self, key: String, text: String) {
        note(&self.notes, &key, &key);
        note(&self.notes, &key, &text);
        self.map.entry(key).or_default().extend([text]);
    }
}

/// `Facts` against a plain map that reads every fact each time.
#[cfg(test)]
mod tests {
    use super::*;

    type Plain = HashMap<String, HashSet<String>>;

    fn word_in(text: &str, name: &str) -> bool {
        text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|w| w == name)
    }

    fn plain_forget(map: &mut Plain, name: &str) {
        map.retain(|k, texts| {
            texts.retain(|t| !word_in(t, name));
            !word_in(k, name) && !texts.is_empty()
        });
    }

    #[test]
    fn forgets_what_a_full_read_forgets() {
        let mut dice = 5u64;
        let mut roll = |sides: usize| {
            dice = dice.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (dice >> 33) as usize % sides
        };
        // `é.len`, the empty name and `a.len` are not one plain word.
        let names = ["a", "b", "i", "n", "xs", "a.len", "é.len", "", "_t1"];
        let texts = [
            "a", "b", "i", "n", "xs", "a.len", "xs.len", "é.len", "(a+1)", "(i*n)", "(xs.len-b)",
            "ab", "_t1", "7",
        ];
        for _ in 0..3000 {
            // Branches of one function: each a fact map and its plain twin.
            let mut branches = vec![(Facts::<HashSet<String>>::default(), Plain::new())];
            for _ in 0..40 {
                let at = roll(branches.len());
                let (key, text) = (texts[roll(texts.len())], texts[roll(texts.len())]);
                let name = names[roll(names.len())];
                match roll(8) {
                    0..=3 => {
                        let (facts, plain) = &mut branches[at];
                        facts.add(key.to_string(), text.to_string());
                        plain.entry(key.to_string()).or_default().insert(text.to_string());
                    }
                    4 => {
                        let (facts, plain) = &mut branches[at];
                        plain.retain(|_, texts| !texts.is_empty());
                        for key in facts.keys().cloned().collect::<Vec<_>>() {
                            if facts[&key].is_empty() {
                                facts.remove(&key);
                            }
                        }
                        facts.forget(name, word_in);
                        plain_forget(plain, name);
                    }
                    5 => {
                        let (facts, plain) = &mut branches[at];
                        facts.drop_texts_about(name, word_in);
                        for texts in plain.values_mut() {
                            texts.retain(|t| !word_in(t, name));
                        }
                    }
                    6 => {
                        let copy = branches[at].clone();
                        branches.push(copy);
                    }
                    _ => {
                        let other = &branches[roll(branches.len())];
                        let mut both = branches[at].1.clone();
                        both.retain(|k, _| other.1.contains_key(k));
                        let facts = Facts::joined(&branches[at].0, &other.0, both.clone());
                        branches.push((facts, both));
                    }
                }
                for (facts, plain) in &branches {
                    assert_eq!(&**facts, plain);
                }
            }
        }
    }
}
