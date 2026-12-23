//! The scenarios: small universes of facts with hand-computed answers. Each one is a set of facts (records, writer lists,
//! certificates, revocations, blocks) and what a replica holding all of them must answer: the head, the conflicts, the
//! floor, the status, the banned writers, the orphans, which records are not stored, and whether a steward fault shows.
//!
//! The answers are written by hand from the description of the rule, not computed by the store. Where two candidates tie on
//! everything but the hash, the expected winner is picked by comparing the real hashes.

use super::support::{World, F};
use crate::d1::head::HeadStatus;
use std::collections::BTreeSet;

#[derive(Default, Clone)]
pub struct Expect {
    pub head: Option<Option<String>>,
    pub conflicts: Option<BTreeSet<String>>,
    pub floor: Option<u64>,
    pub status: Option<HeadStatus>,
    pub banned: Option<BTreeSet<String>>,
    pub orphans: Option<BTreeSet<String>>,
    pub excluded: Option<BTreeSet<String>>,
    pub fault: Option<bool>,
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

impl Expect {
    fn head(mut self, n: &str) -> Self {
        self.head = Some(Some(n.to_string()));
        self
    }
    fn no_head(mut self) -> Self {
        self.head = Some(None);
        self
    }
    fn conflicts(mut self, n: &[&str]) -> Self {
        self.conflicts = Some(set(n));
        self
    }
    fn floor(mut self, f: u64) -> Self {
        self.floor = Some(f);
        self
    }
    fn status(mut self, s: HeadStatus) -> Self {
        self.status = Some(s);
        self
    }
    fn banned(mut self, n: &[&str]) -> Self {
        self.banned = Some(set(n));
        self
    }
    fn orphans(mut self, n: &[&str]) -> Self {
        self.orphans = Some(set(n));
        self
    }
    fn excluded(mut self, n: &[&str]) -> Self {
        self.excluded = Some(set(n));
        self
    }
    fn fault(mut self) -> Self {
        self.fault = Some(true);
        self
    }
}

pub struct Scenario {
    pub name: &'static str,
    /// The short id the description uses (`S1`, `E10b`, ...).
    pub id: &'static str,
    pub facts: Vec<F>,
    pub expect: Expect,
    /// Too many facts to try every delivery order: a seeded sample of orders is tried instead.
    pub sample: bool,
}

use HeadStatus::{BelowFloor, Current};

fn sc(name: &'static str, id: &'static str, facts: Vec<F>, expect: Expect) -> Scenario {
    Scenario {
        name,
        id,
        facts,
        expect,
        sample: false,
    }
}

fn by_hash<'a>(xs: &[&'a F]) -> Vec<&'a F> {
    let mut v: Vec<&F> = xs.to_vec();
    v.sort_by_key(|f| f.rec().hash);
    v
}

fn e() -> Expect {
    Expect::default()
}

pub fn all(w: &World) -> Vec<Scenario> {
    let mut v = chain_and_floor_cases(w);
    v.extend(steward_and_revocation_cases(w));
    v.extend(restore_and_ingest_cases(w));
    v.sort_by_key(|s| s.facts.len());
    v
}

fn chain_and_floor_cases(w: &World) -> Vec<Scenario> {
    let mut out = Vec::new();
    let w1ab = w.list("W1ab", 1, "ab").mk();

    let a1 = w.rec("a1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("a2", "a", 1, 2, &[&a1]).mk();
    let a3 = w.rec("a3", "a", 1, 3, &[&a2]).mk();
    let b2 = w.rec("b2", "b", 1, 1, &[&a1]).mk();
    out.push(sc(
        "S1 chain of 3 against a fork of 1",
        "S1",
        vec![w1ab.clone(), a1.clone(), a2.clone(), a3, b2.clone()],
        e().head("a3").conflicts(&["b2"]).floor(1).status(Current),
    ));

    let r1 = w.rec("r1", "a", 1, 1, &[]).mk();
    let x2 = w.rec("x2", "a", 1, 2, &[&r1]).mk();
    let x3 = w.rec("x3", "a", 1, 3, &[&x2]).mk();
    let x4 = w.rec("x4", "a", 1, 4, &[&x3]).mk();
    let y2 = w.rec("y2", "b", 1, 1, &[&r1]).mk();
    let y3 = w.rec("y3", "b", 1, 2, &[&y2]).mk();
    let y4 = w.rec("y4", "b", 1, 3, &[&y3]).mk();
    let l = by_hash(&[&x4, &y4]);
    out.push(sc(
        "S2 two forks of length 3, tie at rev 4",
        "S2",
        vec![
            w1ab.clone(),
            r1.clone(),
            x2,
            x3,
            x4.clone(),
            y2,
            y3,
            y4.clone(),
        ],
        e().head(l[0].name()).conflicts(&[l[1].name()]),
    ));

    let p2 = w.rec("p2", "a", 1, 2, &[&r1]).mk();
    let q2 = w.rec("q2", "b", 1, 1, &[&r1]).mk();
    let m3 = w.rec("m3", "b", 1, 2, &[&p2, &q2]).mk();
    out.push(sc(
        "S3 duplicates and a merge",
        "S3",
        vec![w1ab.clone(), r1.clone(), p2, q2.clone(), q2, m3.clone(), m3],
        e().head("m3").conflicts(&[]),
    ));

    let g2 = w.rec("g2", "b", 1, 1, &[&r1]).mk();
    let rv = w.rec("rv", "a", 1, 2, &[&r1]).rev(3).mk();
    let gh = w.rec("gh", "a", 1, 2, &[]).rev(2).ghost([0u8; 32]).mk();
    let fg = w.rec("fg", "b", 1, 2, &[&g2]).bad_sig().mk();
    let be = w.rec("be", "a", 1, 2, &[&r1]).block_epoch(2).mk();
    let ws = w.rec("ws", "a", 1, 3, &[&r1]).mk();
    out.push(sc(
        "S4a a wrong rev, a parent nobody has, a signature that does not verify",
        "S4a",
        vec![w1ab.clone(), r1.clone(), g2.clone(), rv, gh, fg],
        e().head("g2").conflicts(&[]).excluded(&["rv", "gh", "fg"]),
    ));
    out.push(sc(
        "S4b header epoch mismatch, wseq skip",
        "S4b",
        vec![w1ab.clone(), r1.clone(), g2.clone(), be, ws],
        e().head("g2").conflicts(&[]).excluded(&["be", "ws"]),
    ));

    let w2ab = w.list("W2ab", 2, "ab").mk();
    let c2 = w.rec("c2", "a", 2, 2, &[&r1]).mk();
    let d2 = w.rec("d2", "b", 1, 1, &[&r1]).mk();
    let d3 = w.rec("d3", "b", 1, 2, &[&d2]).mk();
    let sd = w.rec("sd", "b", 1, 3, &[&d3, &c2]).mk();
    out.push(sc(
        "S5 a current record beats a longer stale fork; a downgrade is invalid",
        "S5",
        vec![
            w1ab.clone(),
            w2ab.clone(),
            r1.clone(),
            c2,
            d2.clone(),
            d3,
            sd,
        ],
        e().head("c2")
            .conflicts(&["d3"])
            .floor(2)
            .status(Current)
            .excluded(&["sd"]),
    ));

    let un = w.rec("un", "c", 1, 1, &[&r1]).mk();
    out.push(sc(
        "S6 everything below the floor",
        "S6",
        vec![w1ab.clone(), w2ab.clone(), r1.clone(), d2, un],
        e().head("d2")
            .conflicts(&[])
            .floor(2)
            .status(BelowFloor)
            .excluded(&["un"]),
    ));

    let w1xy = w.list("W1xy", 1, "xy").mk();
    let w2y = w.list("W2y", 2, "y").mk();
    let xa = w.rec("xa", "x", 1, 1, &[]).mk();
    let xb = w.rec("xb", "x", 1, 2, &[&xa]).mk();
    let yc = w.rec("yc", "y", 2, 1, &[&xb]).mk();
    let xc = w.rec("xc", "x", 1, 3, &[&xb]).mk();
    let xf = w.rec("xf", "x", 1, 1, &[]).mk();
    let xe = w.rec("xe", "x", 2, 4, &[&xc]).mk();
    out.push(sc(
        "S7 a removed writer's history is admitted",
        "S7",
        vec![w1xy.clone(), w2y.clone(), xa.clone(), xb, yc, xc, xf, xe],
        e().head("yc")
            .conflicts(&[])
            .floor(2)
            .orphans(&["xc", "xf"])
            .excluded(&["xe"]),
    ));
    out.push(sc(
        "S8 a key only a removed writer wrote has no head",
        "S8",
        vec![w1xy, w2y, xa],
        e().no_head().status(HeadStatus::None).orphans(&["xa"]),
    ));

    let e2 = w.rec("e2", "b", 1, 1, &[&r1]).mk();
    let e2p = w.rec("e2p", "b", 1, 1, &[&r1]).mk();
    let f2 = w.rec("f2", "a", 1, 2, &[&r1]).mk();
    let three = by_hash(&[&e2, &e2p, &f2]);
    out.push(sc(
        "S9 a writer at its fork limit is still eligible",
        "S9",
        vec![
            w1ab.clone(),
            r1.clone(),
            e2.clone(),
            e2p.clone(),
            f2.clone(),
        ],
        e().head(three[0].name())
            .conflicts(&[three[1].name(), three[2].name()])
            .banned(&[]),
    ));

    let e2q = w.rec("e2q", "b", 1, 1, &[&r1]).mk();
    let bz = w.rec("bz", "b", 1, 2, &[&r1]).mk();
    out.push(sc(
        "S10 a writer over its fork limit is banned",
        "S10",
        vec![w1ab.clone(), r1.clone(), e2, e2p, e2q, bz],
        e().head("r1")
            .conflicts(&[])
            .banned(&["b"])
            .orphans(&["e2", "e2p", "e2q"])
            .excluded(&["bz"]),
    ));

    let w1abv = w.list("W1abv", 1, "abv").mk();
    let h2 = w.rec("h2", "a", 2, 2, &[&r1]).mk();
    let s2 = w.rec("s2", "b", 1, 1, &[&r1]).mk();
    let s3 = w.rec("s3", "b", 1, 2, &[&s2]).mk();
    let s4 = w.rec("s4", "b", 1, 3, &[&s3]).mk();
    let v2 = w.rec("v2", "v", 1, 1, &[&r1]).mk();
    out.push(sc(
        "S11 stale history and a removed writer against a current head",
        "S11",
        vec![w1abv, w2ab.clone(), r1.clone(), h2, s2, s3, s4, v2],
        e().head("h2")
            .conflicts(&["s4"])
            .floor(2)
            .status(Current)
            .orphans(&["v2"]),
    ));

    let t2 = w.rec("t2", "a", 1, 2, &[&r1]).mk();
    let t3 = w.rec("t3", "a", 1, 3, &[&t2]).mk();
    out.push(sc(
        "S12 honest history written before a rotation arrives after it",
        "S12",
        vec![w1ab.clone(), w2ab, r1, t2, t3],
        e().head("t3").floor(2).status(BelowFloor),
    ));

    let k3 = w.rec("k3", "a", 1, 3, &[&a2, &b2]).mk();
    out.push(sc(
        "S13 settling a fork is a record",
        "S13",
        vec![w1ab, a1, a2, b2, k3],
        e().head("k3").conflicts(&[]),
    ));
    out
}

fn steward_and_revocation_cases(w: &World) -> Vec<Scenario> {
    let mut out = Vec::new();
    for (id, name, p) in [
        (
            "E1A",
            "E1A a device's per-partition key removed in one step",
            'A',
        ),
        (
            "E1B",
            "E1B a device's per-partition key removed in one step",
            'B',
        ),
        (
            "E1C",
            "E1C a device's per-partition key removed in one step",
            'C',
        ),
    ] {
        let (d, ee) = (format!("d{p}"), format!("e{p}"));
        let w1 = w.list_of(&format!("E1{p}W1"), 1, &[&d, &ee]).mk();
        let w2 = w.list_of(&format!("E1{p}W2"), 2, &[&ee]).mk();
        let r1 = w.rec(&format!("E1{p}r1"), &ee, 1, 1, &[]).mk();
        let d1 = w.rec(&format!("E1{p}d1"), &d, 1, 1, &[&r1]).mk();
        let df = w.rec(&format!("E1{p}dF"), &d, 1, 2, &[&d1]).mk();
        out.push(sc(
            name,
            id,
            vec![w1, w2, r1, d1, df],
            e().head(&format!("E1{p}r1"))
                .conflicts(&[])
                .floor(2)
                .status(BelowFloor)
                .orphans(&[&format!("E1{p}dF")]),
        ));
    }
    // A steward that lists a key it never recorded cannot remove it, and the rule cannot tell.
    let w1 = w.list_of("E1mW1", 1, &["dC", "eC"]).mk();
    let w2m = w.list_of("E1mW2", 2, &["dC", "eC"]).mk();
    let r1 = w.rec("E1mr1", "eC", 1, 1, &[]).mk();
    let d1 = w.rec("E1md1", "dC", 1, 1, &[&r1]).mk();
    let df = w.rec("E1mdF", "dC", 1, 2, &[&d1]).mk();
    out.push(sc(
        "E1-miss a key the steward lists at the new epoch is eligible",
        "E1-miss",
        vec![w1, w2m, r1, d1, df],
        e().head("E1mdF").status(BelowFloor),
    ));

    let w1a = w.list("E2W1a", 1, "a").mk();
    let w1b = w.list("E2W1b", 1, "b").mk();
    let w2 = w.list("E2W2", 2, "ab").mk();
    let a1 = w.rec("E2a1", "a", 1, 1, &[]).mk();
    let b2 = w.rec("E2b2", "b", 1, 1, &[&a1]).mk();
    let a3 = w.rec("E2a3", "a", 1, 2, &[&a1, &b2]).mk();
    let c3 = w.rec("E2c3", "a", 2, 2, &[&a1]).mk();
    out.push(sc(
        "E2 lists arriving after the records they authorise",
        "E2",
        vec![w1a, w1b, w2, a1, b2, a3, c3],
        e().head("E2c3")
            .conflicts(&["E2a3"])
            .floor(2)
            .status(Current)
            .banned(&[]),
    ));

    // Two lists for one epoch whose union (5) is over the limit (4): a steward fault, and nothing is refused.
    let w1x = w.list("E3W1x", 1, "abc").mk();
    let w1y = w.list("E3W1y", 1, "cde").mk();
    let r1 = w.rec("E3r1", "a", 1, 1, &[]).mk();
    let a1p = w.rec("E3a1p", "a", 1, 1, &[]).mk();
    let mut e3 = Vec::new();
    for wr in ["b", "c", "d", "e"] {
        for k in ["1", "2"] {
            e3.push(w.rec(&format!("E3{wr}{k}"), wr, 1, 1, &[&r1]).mk());
        }
    }
    let top = e3
        .iter()
        .min_by_key(|f| f.rec().hash)
        .unwrap()
        .name()
        .to_string();
    let others: Vec<String> = e3
        .iter()
        .map(|f| f.name().to_string())
        .chain(["E3a1p".to_string()])
        .filter(|n| *n != top)
        .collect();
    let mut facts = vec![w1x, w1y, r1, a1p];
    facts.extend(e3);
    let mut s = sc(
        "E3 two lists at one epoch, union over the limit",
        "E3",
        facts,
        Expect {
            conflicts: Some(others.into_iter().collect()),
            ..e().head(&top).floor(1).fault()
        },
    );
    s.sample = true;
    out.push(s);

    let w1 = w.list("E4W1", 1, "ab").mk();
    let a1 = w.rec("E4a1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("E4a2", "a", 1, 2, &[&a1]).mk();
    let a3 = w.rec("E4a3", "a", 1, 3, &[&a2]).mk();
    let x2 = w.rec("E4x2", "a", 1, 2, &[&a1]).rev(2).mk();
    let x3 = w.rec("E4x3", "a", 1, 3, &[&x2]).mk();
    out.push(sc(
        "E4 a restored device that writes with its restored key is banned",
        "E4",
        vec![w1.clone(), a1.clone(), a2, a3, x2, x3],
        e().no_head().status(HeadStatus::None).banned(&["a"]),
    ));
    let ghost = w
        .rec("E4ghost", "a", 1, 10, &[])
        .rev(10)
        .ghost([0xff; 32])
        .mk();
    out.push(sc(
        "E4b a record that names a parent nobody has waits",
        "E4b",
        vec![w1, a1, ghost],
        e().head("E4a1").excluded(&["E4ghost"]),
    ));

    let w1 = w.list("E5W1", 1, "abx").mk();
    let w2 = w.list("E5W2", 2, "ab").mk();
    let r1 = w.rec("E5r1", "a", 1, 1, &[]).mk();
    let c2 = w.rec("E5c2", "a", 2, 2, &[&r1]).mk();
    let s2 = w.rec("E5s2", "b", 1, 1, &[&r1]).mk();
    let x2 = w.rec("E5x2", "x", 1, 1, &[&r1]).mk();
    let m = w.rec("E5m", "b", 2, 2, &[&c2, &s2, &x2]).mk();
    let mdown = w.rec("E5mdown", "b", 1, 2, &[&c2, &s2, &x2]).mk();
    let mut s = sc(
        "E5 a merge straddling the floor, and its downgrade twin",
        "E5",
        vec![w1, w2, r1, c2, s2, x2, m, mdown],
        e().head("E5m")
            .conflicts(&[])
            .floor(2)
            .status(Current)
            .excluded(&["E5mdown"]),
    );
    s.sample = true;
    out.push(s);

    let w1 = w.list("E6W1", 1, "ab").mk();
    let w2 = w.list("E6W2", 2, "ab").mk();
    let r1 = w.rec("E6r1", "a", 1, 1, &[]).mk();
    let b1 = w.rec("E6b1", "b", 1, 1, &[&r1]).mk();
    let b1p = w.rec("E6b1p", "b", 1, 1, &[&r1]).mk();
    let b1q = w.rec("E6b1q", "b", 1, 1, &[&r1]).mk();
    let lowest = by_hash(&[&b1, &b1p, &b1q])[0].clone();
    let bc = w.rec("E6bc", "b", 2, 2, &[&lowest]).mk();
    out.push(sc(
        "E6 a banned writer is still banned when a later list names it",
        "E6",
        vec![w1, w2, r1, b1, b1p, b1q, bc],
        e().head("E6r1").banned(&["b"]).status(BelowFloor),
    ));

    let w1 = w.list("E7W1", 1, "xy").mk();
    let w2 = w.list("E7W2", 2, "y").mk();
    let w3 = w.list("E7W3", 3, "xy").mk();
    let xa = w.rec("E7xa", "x", 1, 1, &[]).mk();
    let xf = w.rec("E7xf", "x", 1, 2, &[&xa]).mk();
    out.push(sc(
        "E7 a removed writer stays removed when a later list names it",
        "E7",
        vec![w1, w2, w3, xa, xf],
        e().no_head()
            .status(HeadStatus::None)
            .floor(3)
            .orphans(&["E7xf"]),
    ));

    let w1 = w.list("E8W1", 1, "ab").mk();
    let a1 = w.rec("E8a1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("E8a2", "a", 1, 2, &[&a1]).mk();
    let a3 = w.rec("E8a3", "a", 1, 3, &[&a2]).mk();
    let z0 = w.rec("E8z0", "a", 1, 0, &[]).mk();
    let back = w.rec("E8back", "a", 1, 2, &[&a1, &a3]).mk();
    let rs = w.rec("E8rs", "a", 1, 1, &[&a3]).mk();
    out.push(sc(
        "E8 wseq edges: 0, backwards, restart with a parent",
        "E8",
        vec![w1, a1, a2, a3, z0, back, rs],
        e().head("E8back").excluded(&["E8z0", "E8rs"]).banned(&[]),
    ));

    let w1 = w.list("E9W1", 1, "x").mk();
    let w2e = w.list("E9W2", 2, "").mk();
    let xa = w.rec("E9xa", "x", 1, 1, &[]).mk();
    let xf = w.rec("E9xf", "x", 1, 2, &[&xa]).mk();
    out.push(sc(
        "E9 an empty list removes the last writer",
        "E9",
        vec![w1, w2e, xa, xf],
        e().no_head()
            .status(HeadStatus::None)
            .floor(2)
            .orphans(&["E9xf"]),
    ));

    let w1 = w.list("E10W1", 1, "ab").mk();
    let wfar = w.list("E10Wfar", 1 << 63, "").mk();
    let w2 = w.list("E10W2", 2, "ab").mk();
    let r1 = w.rec("E10r1", "a", 1, 1, &[]).mk();
    let c2 = w.rec("E10c2", "b", 2, 1, &[&r1]).mk();
    out.push(sc(
        "E10 a list for a far epoch does not move the floor",
        "E10",
        vec![w1, wfar, w2, r1, c2],
        e().head("E10c2").status(Current).floor(2),
    ));

    let w1 = w.list("E11W1", 1, "ab").mk();
    let w2 = w.list("E11W2", 2, "ab").mk();
    let a1 = w.rec("E11a1", "a", 1, 1, &[]).mk();
    let o2 = w.rec("E11o2", "a", 1, 2, &[&a1]).mk();
    let o3 = w.rec("E11o3", "a", 1, 3, &[&o2]).mk();
    let n2 = w.rec("E11n2", "a", 2, 2, &[&a1]).mk();
    let n3 = w.rec("E11n3", "a", 2, 3, &[&n2]).mk();
    out.push(sc(
        "E11 writes signed twice with the same wseq ban the writer",
        "E11",
        vec![w1, w2, a1, o2, o3, n2, n3],
        e().banned(&["a"]).no_head().status(HeadStatus::None),
    ));

    let w1 = w.list("E12W1", 1, "a").mk();
    let w2 = w.list("E12W2", 2, "ab").mk();
    let r1 = w.rec("E12r1", "a", 1, 1, &[]).mk();
    let bd = w.rec("E12bd", "b", 1, 1, &[&r1]).mk();
    out.push(sc(
        "E12 a record dated before its writer was listed waits",
        "E12",
        vec![w1, w2, r1, bd],
        e().head("E12r1").excluded(&["E12bd"]).status(BelowFloor),
    ));

    let w1 = w.list("E13W1", 1, "a").mk();
    let wbad = w.list("E13Wbad", 2, "az").bad_sig().mk();
    let r1 = w.rec("E13r1", "a", 1, 1, &[]).mk();
    let z2 = w.rec("E13z2", "z", 2, 1, &[&r1]).mk();
    out.push(sc(
        "E13 a list whose signature does not verify is ignored",
        "E13",
        vec![w1, wbad, r1, z2],
        e().head("E13r1")
            .floor(1)
            .status(Current)
            .excluded(&["E13z2"]),
    ));
    out
}

fn restore_and_ingest_cases(w: &World) -> Vec<Scenario> {
    let mut out = Vec::new();

    let w1 = w.list("E4RW1", 1, "ab").mk();
    let w1r = w.list_of("E4RW1r", 1, &["a", "a~2", "b"]).mk();
    let a1 = w.rec("E4Ra1", "a", 1, 1, &[]).mk();
    let a2 = w.rec("E4Ra2", "a", 1, 2, &[&a1]).mk();
    let a3 = w.rec("E4Ra3", "a", 1, 3, &[&a2]).mk();
    let x1 = w.rec("E4Rx1", "a~2", 1, 1, &[&a1]).mk();
    let x2 = w.rec("E4Rx2", "a~2", 1, 2, &[&x1]).mk();
    let l = by_hash(&[&a3, &x2]);
    out.push(sc(
        "E4r a restored device writes with a new key",
        "E4r",
        vec![w1, w1r, a1, a2, a3.clone(), x1, x2.clone()],
        e().head(l[0].name())
            .conflicts(&[l[1].name()])
            .banned(&[])
            .status(Current),
    ));

    let w1 = w.list("E6RW1", 1, "ab").mk();
    let w2 = w.list_of("E6RW2", 2, &["a", "b~2"]).mk();
    let r1 = w.rec("E6Rr1", "a", 1, 1, &[]).mk();
    let b1 = w.rec("E6Rb1", "b", 1, 1, &[&r1]).mk();
    let b1p = w.rec("E6Rb1p", "b", 1, 1, &[&r1]).mk();
    let b1q = w.rec("E6Rb1q", "b", 1, 1, &[&r1]).mk();
    let bn = w.rec("E6Rbn", "b~2", 2, 1, &[&r1]).mk();
    out.push(sc(
        "E6r a banned device writes again with a new key",
        "E6r",
        vec![w1, w2, r1, b1, b1p, b1q, bn],
        e().head("E6Rbn")
            .conflicts(&[])
            .banned(&["b"])
            .status(Current)
            .orphans(&["E6Rb1", "E6Rb1p", "E6Rb1q"]),
    ));

    // A certificate is revoked and the successor's lists replace the voided ones.
    let c1 = w.cert("E10bC1");
    let rv = w.revoke("E10bRv", "C0");
    let w1o = w.list("E10bW1o", 1, "ab").mk();
    let w2x = w.list("E10bW2x", 2, "").mk();
    let w1n = w.list("E10bW1n", 1, "ab").cert("E10bC1").mk();
    let r1 = w.rec("E10br1", "a", 1, 1, &[]).mk();
    let b2 = w.rec("E10bb2", "b", 1, 1, &[&r1]).mk();
    out.push(sc(
        "E10b a certificate revoked and its lists re-issued",
        "E10b",
        vec![c1, rv, w1o, w2x, w1n, r1, b2],
        e().head("E10bb2").floor(1).status(Current),
    ));

    let w1 = w.list("E11RW1", 1, "ab").mk();
    let w2 = w.list("E11RW2", 2, "ab").mk();
    let a1 = w.rec("E11Ra1", "a", 1, 1, &[]).mk();
    let o2 = w.rec("E11Ro2", "a", 1, 2, &[&a1]).mk();
    let n3 = w.rec("E11Rn3", "a", 2, 3, &[&o2]).mk();
    let n4 = w.rec("E11Rn4", "a", 2, 4, &[&n3]).mk();
    out.push(sc(
        "E11r offline drafts signed once, continuing the writer's chain",
        "E11r",
        vec![w1, w2, a1, o2, n3, n4],
        e().head("E11Rn4").banned(&[]).status(Current).floor(2),
    ));

    let w1 = w.list("E14W1", 1, "a").mk();
    let r1 = w.rec("E14r1", "a", 1, 1, &[]).mk();
    let rx = w.rec("E14rx", "a", 1, 1, &[]).tag_u().mk();
    let rbt = w.rec("E14rbt", "a", 1, 2, &[&r1]).block_tag_u().mk();
    out.push(sc(
        "E14 a record for another partition, and a block header for another partition",
        "E14",
        vec![w1.clone(), r1, rx, rbt],
        e().head("E14r1").excluded(&["E14rx", "E14rbt"]),
    ));

    // Blocks that are facts of their own: wrong bytes for an address are discarded and the record keeps waiting.
    let r1b = w.rec("E14br1", "a", 1, 1, &[]).mk();
    let (addr, good) = w.good_block("blk-E14brd", &w.tag, 1);
    let rd = w.rec("E14brd", "a", 1, 2, &[&r1b]).detached(addr).mk();
    let (addr2, _) = w.good_block("blk-E14brd2/never", &w.tag, 1);
    let rd2 = w.rec("E14brd2", "a", 1, 2, &[&r1b]).detached(addr2).mk();
    let bad = w.block_bytes(&w.tag, 1, "blk-E14brd/bad");
    let bad2 = w.block_bytes(&w.tag, 1, "blk-E14brd2/bad");
    let b_bad = w.block_fact("E14bbad", addr, bad, false, &w.tag, 1);
    let b_good = w.block_fact("E14bgood", addr, good, true, &w.tag, 1);
    let b_bad2 = w.block_fact("E14bbad2", addr2, bad2, false, &w.tag, 1);
    out.push(sc(
        "E14b block bytes that do not hash to the address",
        "E14b",
        vec![w1.clone(), r1b, rd, b_bad, b_good, rd2, b_bad2],
        e().head("E14brd").conflicts(&[]).excluded(&["E14brd2"]),
    ));

    let r1c = w.rec("E14cr1", "a", 1, 1, &[]).mk();
    let (addr3, good3) = w.good_block("blk-E14crd3", &w.other_tag, 1);
    let rd3 = w.rec("E14crd3", "a", 1, 2, &[&r1c]).detached(addr3).mk();
    let bt = w.block_fact("E14cbt", addr3, good3, true, &w.other_tag, 1);
    out.push(sc(
        "E14c a block whose header names another partition",
        "E14c",
        vec![w1, r1c, rd3, bt],
        e().head("E14cr1").excluded(&["E14crd3"]),
    ));

    let w1 = w.list("E15W1", 1, "a").mk();
    let bad = [
        w.list("E15Wrealm", 1, "az").realm_q().mk(),
        w.list("E15Wtag", 1, "az").tag_u().mk(),
        w.list("E15Wbig", 1, "abcdz").mk(),
        w.list("E15Wuns", 1, "za").unsorted().mk(),
        w.list("E15Wcx", 2, "a").cert("CX").mk(),
    ];
    let r1 = w.rec("E15r1", "a", 1, 1, &[]).mk();
    let z1 = w.rec("E15z1", "z", 1, 1, &[&r1]).mk();
    let mut facts = vec![w1];
    facts.extend(bad);
    facts.extend([r1, z1]);
    let s = sc(
        "E15 list ingest: realm, partition, size and order; a certificate nobody holds",
        "E15",
        facts,
        e().head("E15r1")
            .floor(1)
            .status(Current)
            .excluded(&["E15z1"]),
    );
    out.push(s);

    let w1 = w.list("E16W1", 1, "ab").mk();
    let r1 = w.rec("E16r1", "a", 1, 1, &[]).mk();
    let b2 = w.rec("E16b2", "b", 1, 1, &[&r1]).mk();
    let dup = w
        .rec("E16dup", "a", 1, 2, &[&r1])
        .parents_raw(vec![r1.rec().hash, r1.rec().hash])
        .mk();
    let mut desc = vec![r1.rec().hash, b2.rec().hash];
    desc.sort_unstable();
    desc.reverse();
    let uns = w
        .rec("E16uns", "b", 1, 2, &[&r1, &b2])
        .parents_raw(desc)
        .mk();
    out.push(sc(
        "E16 record parents: duplicates and order",
        "E16",
        vec![w1, r1, b2, dup, uns],
        e().head("E16b2").excluded(&["E16dup", "E16uns"]),
    ));
    out
}

/// Scenarios of this crate's own, beyond the reference suite (they are not exported to the differential vectors).
pub fn extra(w: &World) -> Vec<Scenario> {
    // An eligible record that is an ancestor of another eligible record only through a removed writer's record is covered
    // by it: it is not a conflict.
    let w1 = w.list("X1W1", 1, "axb").mk();
    let w2 = w.list("X1W2", 2, "ab").mk();
    let r1 = w.rec("X1r1", "a", 1, 1, &[]).mk();
    let x2 = w.rec("X1x2", "x", 1, 1, &[&r1]).mk();
    let m = w.rec("X1m", "b", 2, 1, &[&x2]).mk();
    let mut out = vec![sc(
        "X1 an ancestor reached through a removed writer's record is covered",
        "X1",
        vec![w1, w2, r1, x2, m],
        e().head("X1m").conflicts(&[]).floor(2).status(Current),
    )];

    // A list whose certificate arrives after it, with two copies of its content under signatures that do not verify (one
    // sorts before every signature, one after). Whatever the order, only the list that verifies is held once the certificate
    // is, and the floor and head are the same.
    let c1 = w.cert("E10bC1");
    let genuine = w.list("X11W1", 1, "ab").cert("E10bC1").mk();
    let low = w.list("X11Wlow", 1, "ab").cert("E10bC1").zero_sig().mk();
    let high = w.list("X11Whigh", 1, "ab").cert("E10bC1").max_sig().mk();
    let r1 = w.rec("X11r1", "a", 1, 1, &[]).mk();
    let b2 = w.rec("X11b2", "b", 1, 1, &[&r1]).mk();
    out.push(sc(
        "X11 unverifiable copies of a list whose certificate arrives later",
        "X11",
        vec![c1.clone(), genuine, low.clone(), high.clone(), r1, b2],
        e().head("X11b2").conflicts(&[]).floor(1).status(Current),
    ));

    // The same copies without the list that verifies: once the certificate is held they are all dropped, so there is no
    // floor and nothing is stored.
    let r1 = w.rec("X11cr1", "a", 1, 1, &[]).mk();
    out.push(sc(
        "X11c only copies that do not verify, then the certificate",
        "X11c",
        vec![c1, low, high, r1],
        e().no_head().floor(0).excluded(&["X11cr1"]),
    ));
    out
}
