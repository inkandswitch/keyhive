//! The Lean model in `formal/lean` as a third oracle.
//!
//! `keyline-oracle` is the model's value form compiled to a process. This test
//! feeds it the conformance generator's sets and checks that it agrees with
//! `oracle::naive` on the live set, the caps of live delegations, and every
//! level. The two oracles already agree with each other and with every
//! backend, so agreement here ties the Lean model, and what is proven about
//! it, to the Rust.
//!
//! Ignored by default because it needs the Lean binary. `lean:check` in the
//! dev shell builds it and runs this test with `KEYLINE_LEAN_ORACLE` set.

use keyhive_crypto::{digest::Digest, identifier::Identifier};
use keyline::{
    delegation::Delegation,
    power::Power,
    test_utils::conformance::{
        gen::{ids, CertSet},
        oracle::{naive, Levels},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, OnceLock,
    },
};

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

/// What the model answered, in the crate's terms.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    live: BTreeSet<Digest<Delegation>>,
    caps: BTreeMap<Digest<Delegation>, Power>,
    levels: Levels,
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

/// Ask the model about `set`. Nodes are numbered in `Identifier` order over
/// the same universe `naive` uses: the pool, every endpoint, every revoker.
fn model(set: &CertSet<Vec<u8>>) -> Answer {
    let delegations: Vec<_> = set.delegations().copied().collect();
    let nodes: Vec<Identifier> = ids()
        .chain(
            delegations
                .iter()
                .flat_map(|d| [d.issuer, d.audience, d.subject]),
        )
        .chain(set.revocations().map(|r| r.issuer))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let node = |id: &Identifier| nodes.binary_search(id).expect("node in universe");

    let mut citations: BTreeMap<_, usize> = BTreeMap::new();
    let mut request = format!("nodes {}\n", nodes.len());
    for d in &delegations {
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
    for r in set.revocations() {
        let target = digests
            .iter()
            .position(|h| *h == r.revoke)
            .map_or_else(|| "-".to_owned(), |i| i.to_string());
        writeln!(request, "r {} {target}", node(&r.issuer)).expect("write to a String");
    }
    request.push_str("end\n");

    let lines = Oracle::shared().lock().expect("oracle lock").ask(&request);
    let mut answer = Answer {
        live: BTreeSet::new(),
        caps: BTreeMap::new(),
        levels: Levels::new(),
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
            _ => panic!("unrecognized answer line: {line}"),
        }
    }
    answer
}

#[test]
#[ignore = "needs the Lean oracle binary; run `lean:check`"]
fn lean_model_agrees_with_the_value_oracle() {
    static CASES: AtomicUsize = AtomicUsize::new(0);
    bolero::check!()
        .with_generator(keyhive_codec::laws::arbitrary::<CertSet<Vec<u8>>>())
        .for_each(|set| {
            CASES.fetch_add(1, Ordering::Relaxed);
            let expected = naive::evaluate(set);
            let got = model(set);
            assert_eq!(got.live, expected.live, "live sets");
            let caps: BTreeMap<_, _> = expected
                .live
                .iter()
                .map(|h| (*h, expected.cap[h]))
                .collect();
            assert_eq!(got.caps, caps, "caps of live delegations");
            assert_eq!(got.levels, expected.levels, "levels");
        });
    let cases = CASES.load(Ordering::Relaxed);
    assert!(cases > 0, "bolero generated no sets");
    eprintln!("checked {cases} sets");
}
