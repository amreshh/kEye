//! In-memory sample history for the charts. Nothing is written to disk.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Samples every graph on the main screen shows: one column each, the
/// newest at the right edge. At the default 1 s refresh, a minute.
pub const HISTORY: usize = 60;

/// Samples kept per metric, unless a history sets its own: the graphs'
/// [`HISTORY`] and five minutes at 1 s for the process detail's charts,
/// until [`set_capacity`] says otherwise.
static CAPACITY: AtomicUsize = AtomicUsize::new(300);

/// Sets how many samples histories keep from now on.
pub fn set_capacity(n: usize) {
    CAPACITY.store(n.max(1), Ordering::Relaxed);
}

/// A ring of samples, oldest first.
#[derive(Clone, Debug, Default)]
pub struct History {
    buf: VecDeque<f32>,
    /// 0: the shared capacity.
    cap: usize,
}

impl History {
    #[cfg(test)]
    pub fn new(cap: usize) -> Self {
        History { buf: VecDeque::new(), cap: cap.max(1) }
    }

    pub fn from_samples(samples: impl IntoIterator<Item = f32>) -> Self {
        let mut h = Self::default();
        for s in samples {
            h.push(s);
        }
        h
    }

    pub fn push(&mut self, v: f32) {
        let cap = if self.cap == 0 { CAPACITY.load(Ordering::Relaxed) } else { self.cap };
        while self.buf.len() >= cap {
            self.buf.pop_front();
        }
        self.buf.push_back(if v.is_finite() { v } else { 0.0 });
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[cfg(test)]
    pub fn last(&self) -> Option<f32> {
        self.buf.back().copied()
    }

    /// The newest `n` samples, oldest first.
    #[cfg(test)]
    pub fn tail(&self, n: usize) -> impl Iterator<Item = f32> + Clone + '_ {
        self.buf.iter().skip(self.buf.len().saturating_sub(n)).copied()
    }

    /// The sample `age` steps before the newest (0 is the newest), if kept.
    pub fn at_age(&self, age: usize) -> Option<f32> {
        self.buf.len().checked_sub(age + 1).map(|i| self.buf[i])
    }
}

// In a recording (`--record`), a history is only its newest sample: each
// frame adds one, and the player grows the rest back (see `record::walk`).
impl serde::Serialize for History {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.buf.back().serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for History {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(History::from_samples(Option::<f32>::deserialize(d)?))
    }
}

impl<T: serde::Serialize> serde::Serialize for Ring<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.buf.back().serialize(s)
    }
}

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Ring<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Option::<T>::deserialize(d)?.into_iter().collect())
    }
}

impl History {
    /// The newest sample, if any.
    pub fn newest(&self) -> Option<f32> {
        self.buf.back().copied()
    }

    /// Drops the newest `n` samples.
    pub fn drop_newest(&mut self, n: usize) {
        let keep = self.buf.len().saturating_sub(n);
        self.buf.truncate(keep);
    }
}

impl<T: Clone> Ring<T> {
    pub fn newest(&self) -> Option<&T> {
        self.buf.back()
    }

    pub fn drop_newest(&mut self, n: usize) {
        let keep = self.buf.len().saturating_sub(n);
        self.buf.truncate(keep);
    }
}

/// A ring of anything, oldest first, as long as the [`History`] rings, so
/// its samples line up with theirs.
#[derive(Clone, Debug)]
pub struct Ring<T> {
    buf: VecDeque<T>,
}

impl<T> Default for Ring<T> {
    fn default() -> Self {
        Ring { buf: VecDeque::new() }
    }
}

impl<T> Ring<T> {
    pub fn push(&mut self, v: T) {
        let cap = CAPACITY.load(Ordering::Relaxed);
        while self.buf.len() >= cap {
            self.buf.pop_front();
        }
        self.buf.push_back(v);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// The sample `age` steps before the newest (0 is the newest), if kept.
    pub fn at_age(&self, age: usize) -> Option<&T> {
        self.buf.len().checked_sub(age + 1).map(|i| &self.buf[i])
    }
}

impl<T> FromIterator<T> for Ring<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut r = Ring::default();
        for v in iter {
            r.push(v);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_drops_oldest() {
        let mut h = History::new(3);
        for v in [1.0, 2.0, 3.0, 4.0] {
            h.push(v);
        }
        assert_eq!(h.tail(10).collect::<Vec<_>>(), [2.0, 3.0, 4.0]);
        assert_eq!(h.tail(2).collect::<Vec<_>>(), [3.0, 4.0]);
        assert_eq!(h.last(), Some(4.0));
        assert_eq!((h.at_age(0), h.at_age(2), h.at_age(3)), (Some(4.0), Some(2.0), None));
    }

    #[test]
    fn rings_count_ages_like_histories() {
        let r: Ring<&str> = ["a", "b", "c"].into_iter().collect();
        assert_eq!((r.len(), r.at_age(0), r.at_age(2), r.at_age(3)), (3, Some(&"c"), Some(&"a"), None));
    }

    #[test]
    fn non_finite_becomes_zero() {
        let mut h = History::new(2);
        h.push(f32::NAN);
        assert_eq!(h.last(), Some(0.0));
    }
}
