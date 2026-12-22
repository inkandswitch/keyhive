//! The Rust that `formal/aeneas` proves against the Lean model:
//! `ReferenceKeyline`'s evaluation program ([`eval`]), and a `level` pass
//! written for the proof.
//!
//! The pass is Keyline's `level`, over node indices: a line-for-line
//! transcription of `level` in `formal/lean/Keyline/Value.lean`, in the subset
//! of Rust that Aeneas translates: `Vec`, indexing and `while` loops, no
//! iterators, closures or maps.
//!
//! A level is a `u8`: 0 is no standing, and 1 to 4 are Relay, Read, Edit and
//! Admin. On that encoding the model's `meet` is `min` and its `join` is `max`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

/// `ReferenceKeyline`'s evaluation program: the file `keyline_memory` compiles,
/// not a copy.
#[path = "../../../../keyline_memory/src/reference/eval.rs"]
pub mod eval;

/// No standing.
pub const NONE: u8 = 0;

/// Admin, the top level.
pub const ADMIN: u8 = 4;

/// A delegation usable in a pass, with the cap it conveys at most.
pub struct Edge {
    pub issuer: usize,
    pub audience: usize,
    pub subject: usize,
    pub cap: u8,
}

/// The lesser level: standing along a route is its weakest link.
pub fn meet(a: u8, b: u8) -> u8 {
    if a < b {
        a
    } else {
        b
    }
}

/// The greater level: of two routes, the better one counts.
pub fn join(a: u8, b: u8) -> u8 {
    if a < b {
        b
    } else {
        a
    }
}

/// `x`'s level over `s` in a table over `0 … n - 1`, row-major.
pub fn get(t: &Vec<u8>, n: usize, s: usize, x: usize) -> u8 {
    if s < n && x < n {
        t[s * n + x]
    } else {
        NONE
    }
}

/// Rule 1: every node grounds itself at Admin, unless excluded.
pub fn seed(n: usize, excluded: &Vec<bool>) -> Vec<u8> {
    let mut t = Vec::new();
    let mut i = 0;
    while i < n * n {
        let s = i / n;
        let x = i % n;
        t.push(if s == x && !excluded[s] { ADMIN } else { NONE });
        i += 1;
    }
    t
}

/// Rule 2 at `(s, x)`: an edge about `s` to `x` conveys its issuer's level,
/// clamped by its cap.
pub fn via_edge(m: &Vec<u8>, n: usize, edges: &Vec<Edge>, excluded: &Vec<bool>, s: usize, x: usize) -> u8 {
    let mut acc = NONE;
    let mut i = 0;
    while i < edges.len() {
        let e = &edges[i];
        if e.subject == s && e.audience == x && !excluded[e.audience] {
            acc = join(acc, meet(get(m, n, s, e.issuer), e.cap));
        }
        i += 1;
    }
    acc
}

/// Rule 3 at `(s, x)`: whatever a node with standing over `s` reaches.
pub fn via_member(m: &Vec<u8>, n: usize, s: usize, x: usize) -> u8 {
    let mut acc = NONE;
    let mut k = 0;
    while k < n {
        if k != s {
            acc = join(acc, meet(get(m, n, s, k), get(m, n, k, x)));
        }
        k += 1;
    }
    acc
}

/// One round of rules 2 and 3 over the last table.
pub fn round(m: &Vec<u8>, n: usize, edges: &Vec<Edge>, excluded: &Vec<bool>) -> Vec<u8> {
    let mut t = Vec::new();
    let mut i = 0;
    while i < n * n {
        let s = i / n;
        let x = i % n;
        let rules = join(via_edge(m, n, edges, excluded, s, x), via_member(m, n, s, x));
        t.push(join(get(m, n, s, x), rules));
        i += 1;
    }
    t
}

/// Whether two tables are equal.
pub fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// `level(·, ·, h, ·)` for the exclusion set `excluded`: rounds from the
/// seed until one changes nothing, at most `4 * n * n + 1` of them.
pub fn level(n: usize, edges: &Vec<Edge>, excluded: &Vec<bool>) -> Vec<u8> {
    let mut m = seed(n, excluded);
    let mut fuel = 4 * n * n + 1;
    while fuel > 0 {
        let next = round(&m, n, edges, excluded);
        if same(&next, &m) {
            return m;
        }
        m = next;
        fuel -= 1;
    }
    m
}
