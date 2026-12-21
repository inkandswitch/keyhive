//! The Lean model in `formal/lean` as a third oracle, through
//! `keyline-oracle`: the model's value form compiled to a process.
//!
//! [`evaluate`] numbers a set's nodes, writes the set in the process's line
//! protocol (`formal/lean/Main.lean`), and reads the answer back in the
//! crate's terms. One process serves a whole test run. `KEYLINE_LEAN_ORACLE`
//! names the binary; `lean:check` in the dev shell builds it and sets it.

use super::Levels;
use crate::{delegation::Delegation, power::Power, test_utils::Issued};
use alloc::{
    borrow::ToOwned,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write as _;
use keyhive_crypto::{digest::Digest, identifier::Identifier};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Mutex, OnceLock},
};

/// What the model derives from a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub live: BTreeSet<Digest<Delegation>>,
    /// The cap of every live delegation.
    pub caps: BTreeMap<Digest<Delegation>, Power>,
    /// Stratum 2: every live level, the diagonal included.
    pub levels: Levels,
    /// Stratum 1: every level in the positive graph, the diagonal included.
    pub reaches: Levels,
}

/// Ask the model about a set. Its universe is `extra`, every endpoint of
/// `delegations`, and every revoker, numbered in `Identifier` order. A
/// revocation names its target by digest, and one naming no delegation in
/// `delegations` is inert.
pub fn evaluate<I: IntoIterator<Item = Identifier>>(
    extra: I,
    delegations: &[Issued<Delegation>],
    revocations: &[(Identifier, Digest<Delegation>)],
) -> Answer {
    let nodes: Vec<Identifier> = extra
        .into_iter()
        .chain(
            delegations
                .iter()
                .flat_map(|d| [d.issuer, d.audience, d.subject]),
        )
        .chain(revocations.iter().map(|(k, _)| *k))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let node = |id: &Identifier| nodes.binary_search(id).expect("node in universe");

    let mut citations: BTreeMap<_, usize> = BTreeMap::new();
    let mut request = format!("nodes {}\n", nodes.len());
    for d in delegations {
        let next = citations.len();
        let citation = d.citation.map_or_else(
            || "-".to_owned(),
            |c| citations.entry(c).or_insert(next).to_string(),
        );
        writeln!(
            request,
            "d {} {} {} {} {citation}",
            node(&d.issuer),
            node(&d.audience),
            node(&d.subject),
            tag(d.power),
        )
        .expect("write to a String");
    }
    let digests: Vec<_> = delegations.iter().map(|d| d.digest()).collect();
    for (k, h) in revocations {
        let target = digests
            .iter()
            .position(|d| d == h)
            .map_or_else(|| "-".to_owned(), |i| i.to_string());
        writeln!(request, "r {} {target}", node(k)).expect("write to a String");
    }
    request.push_str("end\n");

    let lines = Oracle::shared().lock().expect("oracle lock").ask(&request);
    let mut answer = Answer {
        live: BTreeSet::new(),
        caps: BTreeMap::new(),
        levels: Levels::new(),
        reaches: Levels::new(),
    };
    let index = |s: &str| s.parse::<usize>().expect("an index");
    for line in &lines {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["live", i] => {
                answer.live.insert(digests[index(i)]);
            }
            ["cap", i, t] => {
                answer.caps.insert(digests[index(i)], power(t));
            }
            ["level", s, x, t] => {
                answer
                    .levels
                    .insert((nodes[index(s)], nodes[index(x)]), power(t));
            }
            ["reach", s, x, t] => {
                answer
                    .reaches
                    .insert((nodes[index(s)], nodes[index(x)]), power(t));
            }
            _ => panic!("unrecognized answer line: {line}"),
        }
    }
    answer
}

struct Oracle {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn shared() -> &'static Mutex<Oracle> {
        static ORACLE: OnceLock<Mutex<Oracle>> = OnceLock::new();
        ORACLE.get_or_init(|| {
            let path = std::env::var("KEYLINE_LEAN_ORACLE")
                .expect("KEYLINE_LEAN_ORACLE names the keyline-oracle binary; run `lean:check`");
            let mut child = Command::new(path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn keyline-oracle");
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
            Mutex::new(Oracle {
                _child: child,
                stdin,
                stdout,
            })
        })
    }

    fn ask(&mut self, request: &str) -> Vec<String> {
        self.stdin
            .write_all(request.as_bytes())
            .expect("write to keyline-oracle");
        self.stdin.flush().expect("flush keyline-oracle");
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let read = self
                .stdout
                .read_line(&mut line)
                .expect("read keyline-oracle");
            assert!(read > 0, "keyline-oracle exited mid-answer");
            match line.trim_end() {
                "end" => return lines,
                l => lines.push(l.to_owned()),
            }
        }
    }
}

fn power(tag: &str) -> Power {
    match tag {
        "L" => Power::Relay,
        "R" => Power::Read,
        "E" => Power::Edit,
        "A" => Power::Admin,
        other => panic!("not a power tag: {other}"),
    }
}

fn tag(p: Power) -> char {
    match p {
        Power::Relay => 'L',
        Power::Read => 'R',
        Power::Edit => 'E',
        Power::Admin => 'A',
    }
}
