"""Stage 2 acceptance tests (ecosystems, versions, slots, yanks, freezes, import of stage-1 exports,
dashboard). Black-box over HTTP. See README.md. Uses test_stage1_compat helpers."""
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_stage1_compat as c  # noqa: E402
from test_stage1_compat import FEED, SCAN, OPS, T1, T2, DEFAULT, rng, err  # noqa: E402

ECOS = ["plain", "wren", "heron", "crane"]
raw = c._call


def call(*a, **kw):
    s, b = raw(*a, **kw)
    return s, _drop(b)


def _drop(o):
    if isinstance(o, dict):
        return {k: _drop(v) for k, v in o.items() if k != "via" and not (k == "requires" and v == [])
                and not (k in ("amended_day", "withdrawn_day", "accepted_until") and v is None)}
    if isinstance(o, list):
        return [_drop(v) for v in o]
    return o


def reset(cfg=None):
    c.reset(cfg)


def rel(eco, pkg, ver, day=0, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return call("POST", "/releases", FEED, b, **kw)


def adv(aid, eco, pkg, ranges, sev=50, lik=100, day=0, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return call("POST", "/advisories", FEED, b, **kw)


def scan(dep, entries, day=0, **kw):
    pk = []
    for e in entries:
        eco, p, v = e if len(e) == 3 else (None,) + tuple(e)
        d = {"package": p, "version": v}
        if eco is not None:
            d["ecosystem"] = eco
        pk.append(d)
    return call("POST", "/deployments/%s/scans" % dep, SCAN, {"day": day, "packages": pk}, **kw)


def exps(q="", tok=OPS):
    return call("GET", "/exposures" + q, tok)


def yank(eco, pkg, ver, day=0, tok=FEED, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return call("POST", "/yanks", tok, b, **kw)


def freeze(dep, frm, until, day, tok=OPS, **kw):
    return call("POST", "/freezes", tok, {"deployment_id": dep, "from": frm, "until": until, "day": day}, **kw)


def plan(day, slots, **kw):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots}, **kw)


def many_deps(n, windows=None, team="t1", crit=1):
    cfg = json.loads(json.dumps(DEFAULT))
    cfg["deployments"] = [{"deployment_id": "e%02d" % i, "team_id": team, "criticality": crit,
                           "windows": windows or list(range(7))} for i in range(n)]
    return cfg


def eco_of(eco):
    return None if eco == "plain" else eco


class Base(unittest.TestCase):
    def setUp(self):
        reset()


# --------------------------------------------------------------------------- ecosystems
class TestEcosystems(Base):
    def test_default_plain_and_echo(self):
        s, b = rel(None, "libz", "1.0.0", day=2)
        self.assertEqual((s, b), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2}}))
        for e in ECOS[1:]:
            s, b = rel(e, "libz", "1.0" if e == "heron" else "1.0.0", day=2)
            self.assertEqual(s, 201, (e, b))
            self.assertEqual(b["release"]["ecosystem"], e)

    def test_invalid_ecosystem(self):
        for v in ["bogus", "PLAIN", "Wren", " wren", "", 5, ["wren"], {}, True]:
            err(self, rel(v, "libz", "1.0.0"), 422, "validation_failed")
            err(self, adv("A", v, "libz", [rng()]), 422, "validation_failed")
            err(self, scan("d1", [(v, "libz", "1.0.0")]), 422, "validation_failed")

    def test_same_name_in_two_ecosystems_are_two_packages(self):
        self.assertEqual(rel("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(rel("crane", "libz", "1.0.0")[0], 201)
        self.assertEqual(rel(None, "libz", "1.0.0")[0], 201)
        err(self, rel("plain", "libz", "1.0.0"), 409, "already_released")
        err(self, rel("crane", "libz", "1.0.0"), 409, "already_released")
        err(self, scan("d1", [("heron", "libz", "1.0")]), 409, "unknown_release")

    def test_advisory_record_and_scoping(self):
        s, b = adv("A1", "heron", "libz", [rng(None, "2.0")], sev=75, day=3)
        self.assertEqual(s, 201)
        self.assertEqual(b["advisory"], {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                         "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 75,
                                         "likelihood": 100, "published_day": 3, "exploited_day": None})
        self.assertEqual(call("GET", "/advisories/A1", OPS)[1]["advisory"]["ecosystem"], "heron")
        s, b = adv("A2", None, "libz", [rng()], day=3)
        self.assertEqual(b["advisory"]["ecosystem"], "plain")

    def test_advisory_applies_only_to_its_ecosystem(self):
        for e, v in [("wren", "1.0.0"), ("crane", "1.0-1"), ("heron", "1.0"), ("plain", "1.0.0")]:
            rel(e, "libz", v)
        adv("A1", "crane", "libz", [rng()], day=0)
        scan("d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(exps()[1]["exposures"], [])
        scan("d2", [("crane", "libz", "1.0-1")], day=1)
        e = exps()[1]["exposures"]
        self.assertEqual([(x["deployment_id"], x["ecosystem"], x["package"], x["version"]) for x in e],
                         [("d2", "crane", "libz", "1.0-1")])
        self.assertEqual(set(e[0]), {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                                     "opened_day", "fix_by", "exploited", "overdue"})  # via is dropped by call()

    def test_deployment_package_order(self):
        for e, p, v in [("wren", "a", "1.0.0"), ("crane", "z", "1.0"), ("heron", "m", "1.0"),
                        ("plain", "b", "1.0.0"), ("wren", "0a", "1.0.0"), ("crane", "a", "1.0")]:
            self.assertEqual(rel(e, p, v)[0], 201)
        s, b = scan("d1", [("wren", "a", "1.0.0"), ("crane", "z", "1.0"), ("heron", "m", "1.0"),
                           ("plain", "b", "1.0.0"), ("wren", "0a", "1.0.0"), ("crane", "a", "1.0")], day=2)
        self.assertEqual(s, 200)
        got = [(p["ecosystem"], p["package"]) for p in b["deployment"]["packages"]]
        self.assertEqual(got, [("crane", "a"), ("crane", "z"), ("heron", "m"), ("plain", "b"), ("wren", "0a"),
                               ("wren", "a")])
        self.assertEqual(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"], b["deployment"]["packages"])

    def test_scan_same_name_two_ecosystems_ok_duplicate_in_one_not(self):
        rel("wren", "libz", "1.0.0"); rel("crane", "libz", "1.0"); rel(None, "libz", "1.0.0")
        self.assertEqual(scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")])[0], 200)
        err(self, scan("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0+x")]), 422, "validation_failed")
        err(self, scan("d1", [(None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")]), 422, "validation_failed")

    def test_scan_unknown_release_checked_in_ecosystem(self):
        rel("wren", "libz", "1.0.0")
        err(self, scan("d1", [("crane", "libz", "1.0.0")]), 409, "unknown_release")
        err(self, scan("d1", [("wren", "libz", "1.0.1")]), 409, "unknown_release")

    def test_exposures_ecosystem_filter(self):
        rel("wren", "libz", "1.0.0"); rel("crane", "libz", "1.0"); rel(None, "libz", "1.0.0")
        for i, e in enumerate(["wren", "crane", "plain"]):
            adv("A%d" % i, e, "libz", [rng()])
        scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(len(exps()[1]["exposures"]), 3)
        for e, aid in [("wren", "A0"), ("crane", "A1"), ("plain", "A2")]:
            got = exps("?ecosystem=" + e)[1]["exposures"]
            self.assertEqual([(x["advisory_id"], x["ecosystem"]) for x in got], [(aid, e)])
        self.assertEqual(exps("?ecosystem=heron")[1], {"exposures": [], "has_more": False})
        for bad in ["bogus", "WREN", "wren,crane", "%5B1%5D"]:
            err(self, exps("?ecosystem=" + bad), 422, "validation_failed")
        got = exps("?ecosystem=wren&deployment_id=d1&limit=5")[1]
        self.assertEqual(len(got["exposures"]), 1)
        self.assertEqual(len(exps("?ecosystem=crane", T1)[1]["exposures"]), 1)
        self.assertEqual(exps("?ecosystem=crane", T2)[1]["exposures"], [])

    def test_ecosystem_filter_pagination(self):
        reset(many_deps(6))
        rel("heron", "libz", "1.0"); rel("wren", "libz", "1.0.0")
        adv("A", "heron", "libz", [rng()]); adv("B", "wren", "libz", [rng()])
        for i in range(6):
            scan("e%02d" % i, [("heron", "libz", "1.0"), ("wren", "libz", "1.0.0")], day=1)
        s, b = exps("?ecosystem=heron&limit=4")
        self.assertEqual((len(b["exposures"]), b["has_more"]), (4, True))
        last = b["exposures"][-1]
        s, b2 = exps("?ecosystem=heron&limit=4&after=%s/%s" % (last["deployment_id"], last["advisory_id"]))
        self.assertEqual((len(b2["exposures"]), b2["has_more"]), (2, False))
        self.assertTrue(all(x["ecosystem"] == "heron" for x in b["exposures"] + b2["exposures"]))

    def test_summary_counts_all_ecosystems(self):
        rel("wren", "libz", "1.0.0"); rel("crane", "libz", "1.0")
        adv("A1", "wren", "libz", [rng()], sev=10); adv("A2", "crane", "libz", [rng()], sev=20)
        scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], day=1)
        s, b = call("GET", "/summary", OPS)
        self.assertEqual((b["open_exposures"], b["risk"]), (2, 3 * 10 + 3 * 20))


# --------------------------------------------------------------------------- versions
VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0", "1.0.0-a-b",
             "1.0.0-alpha.1.2", "1.0.0+001", "1.0.0-0a", "1.0.0-x-1", "1.0.0+a-b.c", "1.0.0-10", "1.0.0--"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "1.2.3.4.5", "0!1", "2.0a1",
              "2.0b0", "999999999!1", "10.0.0.0.0a5"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0:1.0", "1.0-0", "001.0", "1.0-001", "1.a",
              "1~", "1.0+", "1.0-a", "123456789.123456789-123456789"],
}
INVALID = {
    "plain": ["1.0", "1.0.0.0", "01.0.0", "1.0.0-rc1", "", "v1.0.0", "1.0.0+x", "1!1.0.0", "1.0.00"],
    "wren": ["1.4", "01.0.0", "1.0.0-", "1.0.0-01", "1.0.0-a..b", "1.0.0+", "1.0.0-rc_1", "1.0.0+a..b",
             "1.0.0.0", "v1.0.0", "1234567890.0.0", "1.0.0-00", "1.0.0-rc.01", "1.0.0-.a", "1.0.0-a.", "",
             " 1.0.0", "1.0.0 ", "1.0.0-rc.1+", "1.0.0-é"],
    "heron": ["1.2.3.4.5.6", "2.0rc", "2.0.post", "2.0-rc1", "2.0rc1.post1", "!1", "01.0", "1!", "a1", "2.0.rc1",
              "2.0c1", "2.0.RC1", "2.0dev1", "2.0post1", "01!1.0", "2.0rc01", "", "1..0", "1.", ".1",
              "1!2!3", "2.0.dev", "2.0.post1.dev0", "1234567890"],
    "crane": ["a1.0", "1.0-", "1.0_1", "1.0 ", "x:1.0", ":1.0", "1:", "1.0-1-2", "01:1.0", "1234567890.0",
              "1.0-1234567890", "", "-1", "1:2:3", "1.0/1", "1.0é", "~1.0"],
}


class TestVersionSyntax(Base):
    def test_valid(self):
        for eco, vs in VALID.items():
            for v in vs:
                with self.subTest(eco=eco, v=v):
                    s, b = rel(eco_of(eco), "p%d" % VALID[eco].index(v), v)
                    self.assertEqual(s, 201, b)
                    self.assertEqual(b["release"]["version"], v)

    def test_invalid_everywhere(self):
        for eco, vs in INVALID.items():
            for v in vs:
                with self.subTest(eco=eco, v=v):
                    err(self, rel(eco_of(eco), "p", v), 422, "validation_failed")
                    err(self, adv("A", eco_of(eco), "p", [rng(v, None)]), 422, "validation_failed")
                    err(self, adv("A", eco_of(eco), "p", [rng(None, v)]), 422, "validation_failed")
                    err(self, scan("d1", [(eco_of(eco), "p", v)]), 422, "validation_failed")

    def test_version_valid_in_other_ecosystem_is_invalid_here(self):
        for eco, v in [("plain", "1.0.0-rc.1"), ("plain", "1.0"), ("wren", "1.0"), ("wren", "1!1.0.0"),
                       ("heron", "1.0.0-rc.1"), ("heron", "1.0-1"), ("crane", "1.0.0-rc.1-2")]:
            with self.subTest(eco=eco, v=v):
                err(self, rel(eco_of(eco), "p", v), 422, "validation_failed")

    def test_length_limit_64(self):
        ok = "1.0.0-" + "a" * 58
        self.assertEqual(len(ok), 64)
        self.assertEqual(rel("wren", "p", ok)[0], 201)
        err(self, rel("wren", "p", ok + "a"), 422, "validation_failed")
        err(self, adv("A", "wren", "p", [rng(None, ok + "a")]), 422, "validation_failed")
        err(self, scan("d1", [("wren", "p", ok + "a")]), 422, "validation_failed")
        long_c = ("1.1+" * 20)[:64]
        self.assertEqual(len(long_c), 64)
        self.assertEqual(rel("crane", "p", long_c)[0], 201)
        err(self, rel("crane", "p", long_c + "1"), 422, "validation_failed")

    def test_advisory_ranges_validated_in_advisory_ecosystem(self):
        self.assertEqual(adv("A1", "heron", "p", [rng("1.0.dev1", "2!0")])[0], 201)
        err(self, adv("A2", "heron", "p", [rng("1.0.0-rc", None)]), 422, "validation_failed")
        err(self, adv("A3", "wren", "p", [rng("1!1.0", None)]), 422, "validation_failed")
        err(self, adv("A4", "heron", "p", [rng("1.0.post1", "1.0")]), 422, "validation_failed")
        err(self, adv("A5", "crane", "p", [rng("1.0", "1.0-0")]), 422, "validation_failed")  # equal
        err(self, adv("A6", "heron", "p", [rng("1.0", "1.0.0")]), 422, "validation_failed")  # equal
        err(self, adv("A7", "wren", "p", [rng("1.0.0+a", "1.0.0+b")]), 422, "validation_failed")  # equal
        self.assertEqual(adv("A8", "wren", "p", [rng("1.0.0-rc.1", "1.0.0")])[0], 201)
        self.assertEqual(adv("A9", "crane", "p", [rng("1.0~rc1", "1.0")])[0], 201)


ORDER = {
    "plain": [("1.9.0", "1.10.0"), ("0.9.9", "1.0.0"), ("1.2.3", "1.2.4")],
    "wren": [("1.0.0-alpha", "1.0.0-alpha.1"), ("1.0.0-alpha.beta", "1.0.0-alpha.1"),
             ("1.0.0-alpha.beta", "1.0.0-beta"), ("1.0.0-beta", "1.0.0-beta.2"),
             ("1.0.0-beta.2", "1.0.0-beta.11"), ("1.0.0-beta.11", "1.0.0-rc.1"), ("1.0.0-rc.1", "1.0.0"),
             ("1.9.0", "1.10.0"), ("1.0.0-a", "1.0.0-1"), ("1.0.0-a", "1.0.0-b"), ("1.0.0-A", "1.0.0-a"),
             ("1.0.0-9", "1.0.0-10"), ("1.0.0-Z", "1.0.0-a"), ("1.0.0-a-", "1.0.0-a-a"),
             ("1.0.0-x.1", "1.0.0-x.1.0"), ("0.9.9", "1.0.0-0"), ("1.0.0-00a", "1.0.0-0"),
             ("1.0.0-10a", "1.0.0-2"), ("1.0.0-rc.1+zzz", "1.0.0+aaa"), ("1.0.0-1.x", "1.0.0-1.y"),
             ("1.0.0-99999999", "1.0.0-100000000")],
    "heron": [("1.0.dev0", "1.0a1"), ("1.0a1", "1.0a2"), ("1.0a2", "1.0b1"), ("1.0b1", "1.0rc1"),
              ("1.0rc1", "1.0"), ("1.0", "1.0.post1"), ("1.0.post1", "1.0.post2"), ("1.0.post2", "1.1.dev0"),
              ("9.9", "1!0.1"), ("1.9", "1.10"), ("1.0", "1.0.0.1"), ("1.0.dev1", "1.0.dev2"),
              ("0!1.0.post1", "1.0.1"), ("1.0.0.0.0", "1.0.0.0.1"), ("1!1", "2!0"), ("1.0a9", "1.0a10"),
              ("1.0.0.dev9", "1.0a0"), ("1.0.post5", "1.0.1.dev0")],
    "crane": [("1.0~rc1", "1.0"), ("1.0~~", "1.0~"), ("1.0~", "1.0"), ("1.0", "1.0a"), ("1.0a", "1.0."),
              ("1.0.", "1.0+"), ("1.9", "1.10"), ("1.0-1", "1.0-2"), ("1.0-9", "1.0-10"), ("1.0", "1.0-1"),
              ("9.9", "1:0.1"), ("1.0-1", "1.0-a"), ("1.0A", "1.0a"), ("1.0a", "1.0b"), ("1.0", "1.0.1"),
              ("1.0~rc1", "1.0~rc2"), ("2:0.9~rc1-1", "2:0.9-1"), ("1.10+dfsg.1", "1.10+dfsg.2"),
              ("1.0a1", "1.0a2"), ("1.0z", "1.0."), ("1.0-1~a", "1.0-1"), ("1.0a1", "1.0b"),
              ("1.0.0", "1.0.1"), ("0:9.9", "1:0.0")],
}
EQUAL = {
    "wren": [("1.0.0+a", "1.0.0+b"), ("1.0.0", "1.0.0+build.5"), ("1.0.0-rc.1+x", "1.0.0-rc.1")],
    "heron": [("1.0", "1.0.0"), ("1.0", "0!1.0.0.0"), ("1.0.post1", "1.0.0.post1"), ("1.0a1", "1.0.0a1"),
              ("2", "2.0.0.0.0"), ("1.0.dev0", "1.0.0.dev0")],
    "crane": [("1.0", "1.0-0"), ("1.0", "1.00"), ("001.0", "1.0"), ("0:1.0", "1.0"), ("1.0-1", "1.0-001"),
              ("1.0", "1.0-000"), ("1.0a007", "1.0a7")],
}


class TestVersionOrder(Base):
    def one_pair(self, eco, lo, hi):
        reset()
        e = eco_of(eco)
        self.assertEqual(rel(e, "p", lo)[0], 201)
        self.assertEqual(rel(e, "p", hi)[0], 201, "hi must be a different version than lo")
        self.assertEqual(adv("A1", e, "p", [rng(None, hi)])[0], 201)   # older than hi
        self.assertEqual(adv("A2", e, "p", [rng(hi, None)])[0], 201)   # hi or newer
        scan("d1", [(e, "p", lo)], day=1)
        scan("d2", [(e, "p", hi)], day=1)
        got = [(x["deployment_id"], x["advisory_id"], x["version"]) for x in exps()[1]["exposures"]]
        self.assertEqual(got, [("d1", "A1", lo), ("d2", "A2", hi)], "%s: %s < %s" % (eco, lo, hi))

    def test_order(self):
        for eco, pairs in ORDER.items():
            for lo, hi in pairs:
                with self.subTest(eco=eco, lo=lo, hi=hi):
                    self.one_pair(eco, lo, hi)

    def test_equal_versions(self):
        for eco, pairs in EQUAL.items():
            for a, b in pairs:
                with self.subTest(eco=eco, a=a, b=b):
                    reset()
                    e = eco_of(eco)
                    self.assertEqual(rel(e, "p", a)[0], 201)
                    err(self, rel(e, "p", b), 409, "already_released")
                    err(self, rel(e, "p", a), 409, "already_released")
                    adv("A1", e, "p", [rng(None, a)])
                    adv("A2", e, "p", [rng(a, None)])
                    s, r = scan("d1", [(e, "p", b)], day=1)   # b is the same version as the release
                    self.assertEqual(s, 200, r)
                    self.assertEqual(r["deployment"]["packages"][0]["version"], b)  # kept as written
                    got = [(x["advisory_id"], x["version"]) for x in exps()[1]["exposures"]]
                    self.assertEqual(got, [("A2", b)])
                    adv("A3", e, "p", [rng(b, None)], day=1)
                    self.assertIn("A3", [x["advisory_id"] for x in exps()[1]["exposures"]])

    def test_equal_versions_in_advisory_bounds_rejected(self):
        for eco, pairs in EQUAL.items():
            for a, b in pairs:
                with self.subTest(eco=eco, a=a, b=b):
                    err(self, adv("A", eco, "p", [rng(a, b)]), 422, "validation_failed")

    def test_unreleased_equivalent_is_unknown(self):
        rel("heron", "p", "1.0")
        err(self, scan("d1", [("heron", "p", "1.0.1")]), 409, "unknown_release")
        self.assertEqual(scan("d1", [("heron", "p", "1.0.0.0")])[0], 200)  # equal to released 1.0

    def test_text_kept_as_written(self):
        rel("heron", "p", "2.0")
        adv("A", "heron", "p", [rng("1.0", "3")])
        s, b = scan("d1", [("heron", "p", "2.0.0")], day=1)
        self.assertEqual(b["deployment"]["packages"][0]["version"], "2.0.0")
        e = exps()[1]["exposures"][0]
        self.assertEqual(e["version"], "2.0.0")
        a = call("GET", "/advisories/A", OPS)[1]["advisory"]
        self.assertEqual(a["ranges"], [{"introduced": "1.0", "fixed": "3"}])
        scan("d1", [("heron", "p", "2.0")], day=2)
        e = exps()[1]["exposures"][0]
        self.assertEqual((e["version"], e["opened_day"]), ("2.0", 1))   # same exposure, written as the latest scan

    def test_rescan_equivalent_text_keeps_exposure_open(self):
        rel("heron", "p", "2.0")
        adv("A", "heron", "p", [rng()], sev=95)
        scan("d1", [("heron", "p", "2.0")], day=1)
        scan("d1", [("heron", "p", "2.0.0")], day=3)
        e = exps()[1]["exposures"]
        self.assertEqual((len(e), e[0]["opened_day"], e[0]["fix_by"]), (1, 1, 8))


# --------------------------------------------------------------------------- plans
class TestPlansStage2(Base):
    def slots_used(self, ups):
        keys = set()
        n = 0
        for u in ups:
            if u["ecosystem"] == "plain":
                n += 1
            else:
                keys.add((u["ecosystem"], u["package"], u["version"]))
        return n + len(keys)

    def test_shape_has_ecosystem(self):
        reset(many_deps(2))
        rel("heron", "libz", "1.0"); rel("heron", "libz", "2.0")
        adv("A", "heron", "libz", [rng(None, "2.0")])
        scan("e00", [("heron", "libz", "1.0")], day=1)
        s, b = plan(2, 5)
        self.assertEqual(s, 201)
        self.assertEqual(b["plan"]["upgrades"], [{"deployment_id": "e00", "ecosystem": "heron", "package": "libz",
                                                  "version": "2.0"}])

    def test_shared_slot_non_plain(self):
        for eco, v1, v2 in [("heron", "1.0", "2.0"), ("wren", "1.0.0", "2.0.0"), ("crane", "1.0", "2.0")]:
            reset(many_deps(6))
            rel(eco, "libz", v1); rel(eco, "libz", v2)
            adv("A", eco, "libz", [rng(None, v2)])
            for i in range(6):
                scan("e%02d" % i, [(eco, "libz", v1)], day=1)
            s, b = plan(2, 1)
            ups = b["plan"]["upgrades"]
            self.assertEqual(len(ups), 6, (eco, b))   # one slot, six deployments
            self.assertEqual({u["deployment_id"] for u in ups}, {"e%02d" % i for i in range(6)})
            self.assertEqual({u["version"] for u in ups}, {v2})

    def test_plain_one_slot_each(self):
        reset(many_deps(6))
        rel(None, "libz", "1.0.0"); rel(None, "libz", "2.0.0")
        adv("A", None, "libz", [rng(None, "2.0.0")])
        for i in range(6):
            scan("e%02d" % i, [("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(len(plan(2, 4)[1]["plan"]["upgrades"]), 4)
        self.assertEqual(len(plan(3, 6)[1]["plan"]["upgrades"]), 6)

    def test_different_ecosystems_take_separate_slots(self):
        reset(many_deps(5))
        rel("heron", "libz", "1.0"); rel("heron", "libz", "2.0")
        rel("crane", "libz", "1.0"); rel("crane", "libz", "2.0")
        adv("A1", "heron", "libz", [rng(None, "2.0")])
        adv("A2", "crane", "libz", [rng(None, "2.0")])
        for i in range(3):
            scan("e%02d" % i, [("heron", "libz", "1.0")], day=1)
        scan("e03", [("crane", "libz", "1.0")], day=1)
        for slots in (1, 2):
            s, b = plan(1 + slots, slots)
            ups = b["plan"]["upgrades"]
            self.assertEqual(self.slots_used(ups), slots, ups)    # rule 3 and rule 4
            self.assertEqual(len({(u["deployment_id"], u["package"], u["ecosystem"]) for u in ups}), len(ups))
        s, b = plan(5, 10)
        self.assertEqual(len(b["plan"]["upgrades"]), 4)
        self.assertEqual(self.slots_used(b["plan"]["upgrades"]), 2)

    def test_equivalent_written_versions_share_slot(self):
        reset(many_deps(3))
        rel("heron", "libz", "1.0"); rel("heron", "libz", "2.0")
        adv("A", "heron", "libz", [rng(None, "2.0")])
        scan("e00", [("heron", "libz", "1.0")], day=1)
        scan("e01", [("heron", "libz", "1.0.0")], day=1)
        scan("e02", [("heron", "libz", "1.0.0.0")], day=1)
        ups = plan(2, 1)[1]["plan"]["upgrades"]
        self.assertEqual(len(ups), 3)
        self.assertEqual({u["version"] for u in ups}, {"2.0"})

    def test_only_newer_in_ecosystem_order(self):
        reset(many_deps(2))
        for v in ["1.10.0-rc.2", "1.10.0-rc.10", "1.9.0", "1.10.0"]:
            rel("wren", "libz", v)
        adv("A", "wren", "libz", [rng(None, "1.10.0")])
        scan("e00", [("wren", "libz", "1.10.0-rc.2")], day=1)
        ups = plan(2, 5)[1]["plan"]["upgrades"]
        for u in ups:
            self.assertIn(u["version"], ["1.10.0-rc.10", "1.10.0"])   # 1.9.0 is older than rc.2
        self.assertEqual([u["version"] for u in ups], ["1.10.0"])

    def test_no_upgrade_to_equal_version(self):
        reset(many_deps(2))
        rel("heron", "libz", "2.0")
        adv("A", "heron", "libz", [rng()])
        scan("e00", [("heron", "libz", "2.0.0")], day=1)
        self.assertEqual(plan(2, 5)[1]["plan"]["upgrades"], [])

    def test_slots_zero_and_shape(self):
        self.assertEqual(plan(1, 0)[1], {"plan": {"day": 1, "slots": 0, "upgrades": []}})

    def test_upgrade_names_release_as_released(self):
        reset(many_deps(2))
        rel("heron", "libz", "1.0"); rel("heron", "libz", "2.0.0")
        adv("A", "heron", "libz", [rng(None, "2")])
        scan("e00", [("heron", "libz", "1.0")], day=1)
        self.assertEqual(plan(2, 3)[1]["plan"]["upgrades"][0]["version"], "2.0.0")


class TestYanks(Base):
    def test_basic_and_shape(self):
        rel("heron", "libz", "2.0", day=1)
        s, b = yank("heron", "libz", "2.0.0", day=9)
        self.assertEqual((s, b), (200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))
        err(self, yank("heron", "libz", "2.0", day=10), 409, "already_yanked")
        err(self, yank("heron", "libz", "2.0.0.0", day=10), 409, "already_yanked")
        err(self, yank("heron", "libz", "3.0", day=10), 409, "unknown_release")
        err(self, yank("crane", "libz", "2.0", day=10), 409, "unknown_release")
        rel(None, "q", "1.0.0", day=10)
        s, b = yank(None, "q", "1.0.0", day=11)
        self.assertEqual(b, {"yank": {"ecosystem": "plain", "package": "q", "version": "1.0.0", "day": 11}})

    def test_roles_and_validation(self):
        rel("wren", "libz", "1.0.0")
        body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}
        for tok in (SCAN, OPS, T1):
            err(self, call("POST", "/yanks", tok, body), 403, "forbidden")
        err(self, call("POST", "/yanks", None, body), 401, "unauthenticated")
        err(self, call("POST", "/yanks", "bogus", body), 401, "unauthenticated")
        for bad in [{"version": "1.0.0", "day": 1}, {"package": "libz", "day": 1},
                    {"package": "libz", "version": "1.0.0"}, dict(body, extra=1),
                    dict(body, ecosystem="bogus"), dict(body, version="1.0"), dict(body, package="Bad Name"),
                    dict(body, day=-1), dict(body, version=[1]), dict(body, package={"a": 1}), dict(body, day="1")]:
            err(self, call("POST", "/yanks", FEED, bad), 422, "validation_failed")
        err(self, call("POST", "/yanks", FEED, body, key=None), 422, "validation_failed")
        err(self, call("POST", "/yanks", FEED, body, key="x" * 201), 422, "validation_failed")
        self.assertEqual(call("POST", "/yanks", FEED, body)[0], 200)   # failed requests yanked nothing

    def test_stale_and_state_order(self):
        rel("wren", "libz", "1.0.0", day=5)
        err(self, yank("wren", "libz", "1.0.0", day=2), 409, "stale_time")
        err(self, yank("wren", "libz", "9.9.9", day=2), 409, "stale_time")  # stale before unknown_release
        err(self, yank("wren", "libz", "9.9.9", day=5), 409, "unknown_release")
        self.assertEqual(yank("wren", "libz", "1.0.0", day=5)[0], 200)
        err(self, yank("wren", "libz", "1.0.0", day=4), 409, "stale_time")  # stale before already_yanked
        err(self, yank("wren", "libz", "1.0.0", day=50), 409, "already_yanked")
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 5)          # a refusal does not raise the day

    def test_idempotent(self):
        rel("wren", "libz", "1.0.0")
        b = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1}
        r1 = call("POST", "/yanks", FEED, b, key="Y1")
        r2 = call("POST", "/yanks", FEED, b, key="Y1")
        self.assertEqual(r1[0], 200)
        self.assertEqual(r1, r2)
        rel("wren", "q", "1.0.0", day=3)
        self.assertEqual(call("POST", "/yanks", FEED, b, key="Y1"), r1)      # replay before stale_time
        err(self, call("POST", "/yanks", FEED, dict(b, version="1.0.1"), key="Y1"), 409, "idempotency_key_reuse")
        err(self, call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 3}, key="Y1"),
            409, "idempotency_key_reuse")
        e1 = call("POST", "/yanks", FEED, dict(b, day=4), key="Y2")
        err(self, e1, 409, "already_yanked")
        self.assertEqual(call("POST", "/yanks", FEED, dict(b, day=4), key="Y2"), e1)

    def test_yanked_never_planned_scan_may_report_it(self):
        reset(many_deps(2))
        for v in ["1.0", "2.0", "2.0.post1", "3.0"]:
            rel("heron", "libz", v)
        adv("A", "heron", "libz", [rng(None, "2.0")])
        scan("e00", [("heron", "libz", "1.0")], day=1)
        yank("heron", "libz", "2.0", day=2)
        ups = plan(3, 5)[1]["plan"]["upgrades"]
        self.assertEqual([u["version"] for u in ups], ["2.0.post1"])
        yank("heron", "libz", "2.0.post1", day=4)
        yank("heron", "libz", "3.0", day=4)
        self.assertEqual(plan(5, 5)[1]["plan"]["upgrades"], [])
        s, b = scan("e01", [("heron", "libz", "2.0")], day=6)           # a scan may report a yanked release
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["packages"][0]["version"], "2.0")
        s, b = scan("e00", [("heron", "libz", "3.0")], day=7)
        self.assertEqual(s, 200)

    def test_yank_does_not_alter_earlier_plan(self):
        reset(many_deps(2))
        for v in ["1.0.0", "2.0.0"]:
            rel("wren", "libz", v)
        adv("A", "wren", "libz", [rng(None, "2.0.0")])
        scan("e00", [("wren", "libz", "1.0.0")], day=1)
        s, p1 = plan(2, 5, key="PK")
        self.assertEqual(len(p1["plan"]["upgrades"]), 1)
        yank("wren", "libz", "2.0.0", day=3)
        self.assertEqual(plan(2, 5, key="PK"), (s, p1))                    # replay unchanged
        self.assertEqual(plan(4, 5)[1]["plan"]["upgrades"], [])


class TestFreezes(Base):
    def setUp(self):
        super().setUp()
        for v in ["1.0.0", "2.0.0"]:
            rel(None, "libz", v)
        adv("A", None, "libz", [rng(None, "2.0.0")])
        scan("d3", [(None, "libz", "1.0.0")], day=1)

    def test_shape_and_validation(self):
        s, b = freeze("d1", 12, 15, 10)
        self.assertEqual((s, b), (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}))
        self.assertEqual(freeze("d1", 10, 10, 10)[0], 201)         # from == day, until == from
        for bad in [(9, 15, 10), (12, 11, 10), (-1, 3, 10)]:
            err(self, freeze("d1", *bad), 422, "validation_failed")
        base = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        for k in ("deployment_id", "from", "until", "day"):
            bb = dict(base); del bb[k]
            err(self, call("POST", "/freezes", OPS, bb), 422, "validation_failed")
        for k, bad in [("from", "12"), ("from", 1.5), ("until", None), ("day", True), ("deployment_id", [1]),
                       ("deployment_id", 5), ("from", [1]), ("until", {"a": 1})]:
            err(self, call("POST", "/freezes", OPS, dict(base, **{k: bad})), 422, "validation_failed")
        err(self, call("POST", "/freezes", OPS, dict(base, extra=1)), 422, "validation_failed")
        err(self, call("POST", "/freezes", OPS, base, key=None), 422, "validation_failed")

    def test_roles_and_scoping(self):
        err(self, call("POST", "/freezes", None, {}), 401, "unauthenticated")
        ok = {"from": 1, "until": 2, "day": 1}
        for tok in (FEED, SCAN):
            err(self, call("POST", "/freezes", tok, dict(ok, deployment_id="d1")), 403, "forbidden")
        self.assertEqual(call("POST", "/freezes", T1, dict(ok, deployment_id="d1"))[0], 201)
        err(self, call("POST", "/freezes", T1, dict(ok, deployment_id="d3")), 404, "not_found")
        err(self, call("POST", "/freezes", T2, dict(ok, deployment_id="d1")), 404, "not_found")
        self.assertEqual(call("POST", "/freezes", T2, dict(ok, deployment_id="d3"))[0], 201)
        err(self, call("POST", "/freezes", OPS, dict(ok, deployment_id="nope")), 404, "not_found")
        err(self, call("POST", "/freezes", FEED, {"deployment_id": "nope"}), 403, "forbidden")

    def test_stale_and_idempotency(self):
        rel(None, "q", "1.0.0", day=20)
        err(self, freeze("d1", 25, 26, 19), 409, "stale_time")
        r1 = call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 25, "until": 26, "day": 20}, key="F1")
        self.assertEqual(r1[0], 201)
        rel(None, "q", "1.0.1", day=30)
        self.assertEqual(call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 25, "until": 26, "day": 20},
                              key="F1"), r1)
        err(self, call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 25, "until": 27, "day": 20}, key="F1"),
            409, "idempotency_key_reuse")
        err(self, freeze("d1", 40, 41, 29), 409, "stale_time")

    def test_frozen_days_skip_plan(self):
        self.assertEqual(freeze("d3", 10, 12, 8)[0], 201)
        self.assertEqual(len(plan(9, 5)[1]["plan"]["upgrades"]), 1)            # not frozen on 9
        for d in (10, 11, 12):
            self.assertEqual(plan(d, 5)[1]["plan"]["upgrades"], [], "day %d" % d)
        self.assertEqual(len(plan(13, 5)[1]["plan"]["upgrades"]), 1)

    def test_freeze_from_equals_day(self):
        self.assertEqual(freeze("d3", 8, 8, 8)[0], 201)
        self.assertEqual(plan(8, 5)[1]["plan"]["upgrades"], [])
        self.assertEqual(len(plan(9, 5)[1]["plan"]["upgrades"]), 1)

    def test_multiple_and_overlapping_freezes(self):
        freeze("d3", 10, 11, 8); freeze("d3", 14, 14, 8); freeze("d3", 11, 13, 8)
        for d in (10, 11, 12, 13, 14):
            self.assertEqual(plan(d, 5)[1]["plan"]["upgrades"], [], d)
        self.assertEqual(len(plan(15, 5)[1]["plan"]["upgrades"]), 1)

    def test_freeze_only_affects_its_deployment_and_frees_slot(self):
        scan("d1", [(None, "libz", "1.0.0")], day=1)
        freeze("d3", 7, 7, 2)     # day 7: d1 windows [0,3] -> 7%7=0 ok; d3 frozen
        ups = plan(7, 1)[1]["plan"]["upgrades"]
        self.assertEqual([u["deployment_id"] for u in ups], ["d1"])   # slot not wasted on frozen d3

    def test_freeze_and_windows_both_needed(self):
        scan("d2", [(None, "libz", "1.0.0")], day=1)      # d2 windows [1]
        self.assertEqual({u["deployment_id"] for u in plan(7, 9)[1]["plan"]["upgrades"]}, {"d3"})
        freeze("d2", 8, 8, 7)
        self.assertEqual({u["deployment_id"] for u in plan(8, 9)[1]["plan"]["upgrades"]}, {"d3"})   # frozen
        self.assertEqual({u["deployment_id"] for u in plan(15, 9)[1]["plan"]["upgrades"]}, {"d2", "d3"})

    def test_freeze_in_future_does_not_block_before(self):
        freeze("d3", 100, 200, 8)
        self.assertEqual(len(plan(9, 5)[1]["plan"]["upgrades"]), 1)

    def test_team_freeze_effect(self):
        self.assertEqual(call("POST", "/freezes", T2, {"deployment_id": "d3", "from": 9, "until": 9, "day": 9})[0], 201)
        self.assertEqual(plan(9, 5)[1]["plan"]["upgrades"], [])


class TestPolicyStage2(Base):
    def test_oldest_closing_version_in_ecosystem_order(self):
        reset(many_deps(1))
        for v in ["1.0", "1.5", "2.0.dev1", "2.0", "2.0.post1", "3.0"]:
            rel("heron", "libz", v)
        adv("A", "heron", "libz", [rng(None, "2.0")])
        scan("e00", [("heron", "libz", "1.0")], day=1)
        ups = plan(2, 5)[1]["plan"]["upgrades"]
        self.assertEqual(ups, [{"deployment_id": "e00", "ecosystem": "heron", "package": "libz", "version": "2.0"}])

    def test_oldest_outside_all_ranges_and_not_yanked(self):
        reset(many_deps(1))
        for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]:
            rel("wren", "libz", v)
        adv("A", "wren", "libz", [rng(None, "1.1.0"), rng("1.2.0", "2.0.0")])
        scan("e00", [("wren", "libz", "1.0.0")], day=1)
        self.assertEqual(plan(2, 2)[1]["plan"]["upgrades"][0]["version"], "1.1.0")
        yank("wren", "libz", "1.1.0", day=3)
        self.assertEqual(plan(4, 2)[1]["plan"]["upgrades"][0]["version"], "2.0.0")   # 1.2.0 is inside a range

    def test_highest_weight_first_limited_by_slots(self):
        reset(many_deps(3, crit=2))
        for e, a, b in [("heron", "1.0", "2.0"), ("wren", "1.0.0", "2.0.0"), ("crane", "1.0", "2.0")]:
            rel(e, "libz", a); rel(e, "libz", b)
        adv("A1", "heron", "libz", [rng(None, "2.0")], sev=10)
        adv("A2", "wren", "libz", [rng(None, "2.0.0")], sev=90)
        adv("A3", "crane", "libz", [rng(None, "2.0")], sev=50)
        scan("e00", [("heron", "libz", "1.0")], day=1)
        scan("e01", [("wren", "libz", "1.0.0")], day=1)
        scan("e02", [("crane", "libz", "1.0")], day=1)
        ups = plan(2, 2)[1]["plan"]["upgrades"]
        self.assertEqual({u["ecosystem"] for u in ups}, {"wren", "crane"})

    def test_shared_slot_lets_more_exposures_close(self):
        reset(many_deps(4, crit=1))
        rel("wren", "libz", "1.0.0"); rel("wren", "libz", "2.0.0"); rel(None, "q", "1.0.0"); rel(None, "q", "2.0.0")
        adv("A", "wren", "libz", [rng(None, "2.0.0")], sev=10)
        adv("B", None, "q", [rng(None, "2.0.0")], sev=60)
        for i in range(3):
            scan("e%02d" % i, [("wren", "libz", "1.0.0")], day=1)
        scan("e03", [("plain", "q", "1.0.0")], day=1)
        ups = plan(2, 2)[1]["plan"]["upgrades"]
        self.assertEqual(len(ups), 4)


# --------------------------------------------------------------------------- import / export
class TestImportStage1(Base):
    @classmethod
    def load(cls):
        with open(os.path.join(HERE, "fixtures", "stage1_export.json")) as f:
            return json.load(f)

    def test_import_stage1_export(self):
        fx = self.load()
        s, r = call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)
        self.assertEqual(s, 204, r)
        tk = fx["tokens"]
        st = fx["state"]
        strip = c._strip
        self.assertEqual(strip(call("GET", "/summary", OPS)[1]), st["summary"])
        self.assertEqual(strip(call("GET", "/exposures", OPS)[1]), st["exposures"])
        for k, p in [("d1", "/deployments/d1"), ("d2", "/deployments/d2"), ("d3", "/deployments/d3"),
                     ("adv", "/advisories/A1")]:
            self.assertEqual(strip(call("GET", p, OPS)[1]), st[k], k)
        self.assertEqual(strip(call("GET", "/deployments/d1", tk["t1"])[1]), st["team_d1"])
        for e in call("GET", "/exposures", OPS)[1]["exposures"]:
            self.assertEqual(e["ecosystem"], "plain")
        self.assertEqual(call("GET", "/advisories/A1", OPS)[1]["advisory"]["ecosystem"], "plain")
        self.assertEqual(len(exps("?ecosystem=plain")[1]["exposures"]), 1)
        self.assertEqual(exps("?ecosystem=wren")[1]["exposures"], [])
        err(self, call("GET", "/deployments/d1", tk["t1_old"]), 401, "unauthenticated")

    def test_completed_responses_repeated_exactly(self):
        fx = self.load()
        self.assertEqual(call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)[0], 204)
        for r in fx["replays"]:
            s, b = raw(r["method"], r["path"], r["token"], r["body"], key=r["key"])
            self.assertEqual((s, b), (r["status"], r["response"]), "replay of %s %s key %s" % (
                r["method"], r["path"], r["key"]))

    def test_quarter_continues(self):
        fx = self.load()
        call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)
        err(self, rel(None, "z", "1.0.0", day=6), 409, "stale_time")          # highest accepted day (7) carried over
        self.assertEqual(rel(None, "z", "1.0.0", day=7)[0], 201)
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 7)
        err(self, plan(7, 5), 409, "already_planned")
        err(self, rel(None, "libz", "1.2.0", day=8), 409, "already_released")
        err(self, call("POST", "/tokens", OPS, {"team_id": "t1", "token": fx["tokens"]["t1"], "day": 8}), 409, "token_taken")
        err(self, call("POST", "/tokens", OPS, {"team_id": "t1", "token": fx["tokens"]["t1_old"], "day": 8}),
            409, "token_taken")
        self.assertEqual(rel("heron", "libz", "1.0", day=8)[0], 201)        # stage-2 features work on top
        ups = plan(14, 5)[1]["plan"]["upgrades"]
        self.assertTrue(any(u["deployment_id"] == "d1" and u["ecosystem"] == "plain" and u["package"] == "libz"
                            for u in ups), ups)

    def test_import_rejects_garbage_and_changes_nothing(self):
        rel(None, "keep", "1.0.0", day=2)
        for raw in ["{}", "[]", "nope", '{"teams": 1}', "null", '{"export": {}}']:
            s, r = call("POST", "/_test/import", raw=raw, key=None, timeout=10)
            self.assertEqual(s, 422, raw)
        err(self, rel(None, "keep", "1.0.0", day=2), 409, "already_released")

    def test_stage2_export_roundtrip(self):
        reset(many_deps(3))
        for e, v1, v2 in [("heron", "1.0", "2.0"), ("wren", "1.0.0", "2.0.0")]:
            rel(e, "libz", v1, day=1); rel(e, "libz", v2, day=1)
        adv("A1", "heron", "libz", [rng(None, "2.0")], sev=80, day=1)
        scan("e00", [("heron", "libz", "1.0")], day=2)
        scan("e01", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0.0")], day=2)
        call("POST", "/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 3}, key="YK")
        call("POST", "/freezes", OPS, {"deployment_id": "e01", "from": 9, "until": 9, "day": 3}, key="FZ")
        call("POST", "/advisories/A1/exploited", FEED, {"day": 4}, key="EX")
        pl = call("POST", "/plans", OPS, {"day": 7, "slots": 1}, key="PL")
        paths = ("/summary", "/exposures", "/deployments/e00", "/deployments/e01", "/advisories/A1")
        before = [call("GET", p, OPS) for p in paths]
        s, doc = call("GET", "/_test/export", key=None)
        self.assertEqual(s, 200)
        reset()
        self.assertEqual(call("POST", "/_test/import", body=doc, key=None, timeout=10)[0], 204)
        self.assertEqual(before, [call("GET", p, OPS) for p in paths])
        self.assertEqual(call("POST", "/plans", OPS, {"day": 7, "slots": 1}, key="PL"), pl)
        err(self, yank("wren", "libz", "2.0.0", day=8), 409, "already_yanked")
        self.assertEqual(call("POST", "/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "2.0.0",
                                                       "day": 3}, key="YK")[0], 200)
        self.assertEqual(call("POST", "/freezes", OPS, {"deployment_id": "e01", "from": 9, "until": 9, "day": 3},
                              key="FZ"),
                         (201, {"freeze": {"deployment_id": "e01", "from": 9, "until": 9, "day": 3}}))
        ups = plan(9, 9)[1]["plan"]["upgrades"]
        self.assertTrue(all(u["deployment_id"] != "e01" for u in ups), ups)   # freeze survived the import


# --------------------------------------------------------------------------- dashboard
class TestDashboardStatic(Base):
    def html(self):
        import urllib.request
        with urllib.request.urlopen(urllib.request.Request(c.BASE + "/dashboard"), timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("text/html", r.headers.get("Content-Type", ""))
            return r.read().decode("utf-8", "replace")

    def test_served_without_token_with_testids(self):
        html = self.html()
        for tid in ["dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "exposures-ecosystem",
                    "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
                    "summary-risk", "exposures"]:
            self.assertRegex(html, r"data-testid\s*=\s*[\"']%s[\"']" % re.escape(tid), tid)
        for v in ("", "plain", "wren", "heron", "crane"):
            self.assertRegex(html, r"value\s*=\s*[\"']%s[\"']" % v)

    def test_no_external_hosts(self):
        html = self.html()
        for m in re.finditer(r"""(?:src|href|action)\s*=\s*["']\s*((?:https?:)?//[^"']+)""", html, re.I):
            self.fail("external reference: " + m.group(1))
        for m in re.finditer(r"""url\(\s*["']?((?:https?:)?//[^)"']+)""", html, re.I):
            self.fail("external css: " + m.group(1))
        for m in re.finditer(r"""@import\s+["']((?:https?:)?//[^"']+)""", html, re.I):
            self.fail("external import: " + m.group(1))

    def test_api_still_needs_token(self):
        err(self, call("GET", "/summary", None), 401, "unauthenticated")


try:
    from playwright.sync_api import sync_playwright, expect
    HAVE_PW = True
except Exception:  # pragma: no cover
    HAVE_PW = False


@unittest.skipUnless(HAVE_PW, "playwright not installed")
class TestDashboardBrowser(unittest.TestCase):
    pw = None
    browser = None

    @classmethod
    def setUpClass(cls):
        cls.pw = sync_playwright().start()
        last = None
        for kw in ({"channel": "msedge"}, {"channel": "chrome"}, {}):
            try:
                cls.browser = cls.pw.chromium.launch(headless=True, **kw)
                break
            except Exception as e:  # noqa
                last = e
        if cls.browser is None:
            cls.pw.stop()
            raise unittest.SkipTest("no browser available: %s" % last)

    @classmethod
    def tearDownClass(cls):
        if cls.browser:
            cls.browser.close()
        if cls.pw:
            cls.pw.stop()

    def setUp(self):
        reset(many_deps(60 if self._testMethodName == "test_first_50_rows" else 3, crit=2))
        self.ctx = self.browser.new_context()
        self.page = self.ctx.new_page()
        self.page.set_default_timeout(5000)
        self.external = []
        base_host = re.sub(r"^https?://", "", c.BASE)

        def on_req(r):
            u = r.url
            if not u.startswith(("data:", "blob:", "about:")) and base_host not in u:
                self.external.append(u)
        self.page.on("request", on_req)

    def tearDown(self):
        self.ctx.close()
        self.assertEqual(self.external, [], "page loaded from another host")

    def T(self, tid):
        return self.page.locator('[data-testid="%s"]' % tid)

    def visible(self, tid):
        loc = self.T(tid)
        return loc.count() > 0 and loc.first.is_visible()

    def seed(self):
        rel("heron", "libz", "1.0"); rel("wren", "libz", "1.0.0"); rel("crane", "libz", "1.0"); rel(None, "libz", "1.0.0")
        adv("A1", "heron", "libz", [rng()], sev=95, day=0)
        adv("A2", "wren", "libz", [rng()], sev=50, day=0)
        adv("A3", "crane", "libz", [rng()], sev=10, day=0)
        adv("A4", None, "libz", [rng()], sev=75, day=0)
        scan("e00", [("heron", "libz", "1.0"), ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"),
                     ("plain", "libz", "1.0.0")], day=1)
        scan("e01", [("heron", "libz", "1.0")], day=1)

    def open_ok(self):
        self.page.goto(c.BASE + "/dashboard")
        self.T("dashboard-token").fill(OPS)
        self.T("dashboard-open").click()

    def rows(self):
        return self.page.eval_on_selector_all(
            '[data-testid="exposures"] > *', "els => els.map(e => e.getAttribute('data-testid'))")

    def keys(self, api):
        return ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in api]

    def test_hidden_before_open(self):
        self.seed()
        self.page.goto(c.BASE + "/dashboard")
        for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            self.assertFalse(self.visible(t), t)
        self.assertEqual(self.page.locator('[data-testid^="exposure-"]:visible').count(), 0)
        self.assertFalse(self.visible("dashboard-error"))
        self.assertTrue(self.T("dashboard-token").is_visible())
        self.assertTrue(self.T("dashboard-open").is_visible())

    def test_bad_token_shows_error_no_fleet(self):
        self.seed()
        self.page.goto(c.BASE + "/dashboard")
        for tok in ("nope", T1, FEED, ""):
            self.T("dashboard-token").fill(tok)
            self.T("dashboard-open").click()
            expect(self.T("dashboard-error")).to_be_visible()
            self.assertTrue(self.T("dashboard-error").inner_text().strip())
            for t in ("summary-day", "summary-risk", "summary-open-exposures"):
                self.assertFalse(self.visible(t), t)
            self.assertEqual(self.page.locator('[data-testid^="exposure-"]:visible').count(), 0)

    def test_summary_and_rows(self):
        self.seed()
        call("POST", "/advisories/A1/exploited", FEED, {"day": 2})
        adv("A5", None, "libz", [rng()], sev=95, day=2)        # opens day 2 on e00, fix_by 9
        rel(None, "bump", "1.0.0", day=10)                      # day 10 > 9: A5 overdue (not exploited)
        self.open_ok()
        sm = call("GET", "/summary", OPS)[1]
        expect(self.T("summary-day")).to_have_text(str(sm["day"]))
        for tid, k in [("summary-open-exposures", "open_exposures"), ("summary-overdue", "overdue"),
                       ("summary-exploited-open", "exploited_open"), ("summary-risk", "risk")]:
            expect(self.T(tid)).to_have_text(str(sm[k]))
        self.assertFalse(self.visible("dashboard-error"))
        api = call("GET", "/exposures?limit=50", OPS)[1]["exposures"]
        expect(self.T("exposures").locator("> *")).to_have_count(len(api))
        self.assertEqual(self.rows(), self.keys(api))
        states = set()
        for e in api:
            k = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
            expect(self.T(k + "-package")).to_have_text("%s %s" % (e["ecosystem"], e["package"]))
            expect(self.T(k + "-version")).to_have_text(e["version"])
            expect(self.T(k + "-due")).to_have_text(str(e["fix_by"]))
            want = "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")
            expect(self.T(k + "-state")).to_have_text(want)
            states.add(want)
        self.assertEqual(states, {"exploited", "overdue", "open"})

    def test_ecosystem_select_and_refresh(self):
        self.seed()
        self.open_ok()
        sel = self.T("exposures-ecosystem")
        vals = sel.locator("option").evaluate_all("o => o.map(x => x.value)")
        self.assertEqual(sorted(vals), sorted(["", "plain", "wren", "heron", "crane"]))
        sel.select_option("heron")
        api = call("GET", "/exposures?ecosystem=heron&limit=50", OPS)[1]["exposures"]
        self.assertEqual(len(api), 2)
        expect(self.T("exposures").locator("> *")).to_have_count(2)
        self.assertEqual(self.rows(), self.keys(api))
        for e in api:
            expect(self.T("exposure-%s/%s-package" % (e["deployment_id"], e["advisory_id"]))).to_have_text("heron libz")
        sel.select_option("crane")
        expect(self.T("exposures").locator("> *")).to_have_count(1)
        sel.select_option("")
        expect(self.T("exposures").locator("> *")).to_have_count(5)
        sel.select_option("heron")
        expect(self.T("exposures").locator("> *")).to_have_count(2)
        scan("e02", [("heron", "libz", "1.0")], day=2)
        self.T("dashboard-refresh").click()
        expect(self.T("exposures").locator("> *")).to_have_count(3)
        self.assertEqual(sel.input_value(), "heron")
        self.assertEqual(self.T("dashboard-token").input_value(), OPS)
        expect(self.T("summary-open-exposures")).to_have_text(str(call("GET", "/summary", OPS)[1]["open_exposures"]))
        self.assertFalse(self.visible("dashboard-error"))

    def test_error_after_success_hides_fleet_and_recovers(self):
        self.seed()
        self.open_ok()
        expect(self.T("summary-risk")).to_be_visible()
        self.T("dashboard-token").fill("wrong")
        self.T("dashboard-open").click()
        expect(self.T("dashboard-error")).to_be_visible()
        self.assertEqual(self.page.locator('[data-testid^="exposure-"]:visible').count(), 0)
        self.assertFalse(self.visible("summary-risk"))
        self.T("dashboard-token").fill(OPS)
        self.T("dashboard-open").click()
        expect(self.T("summary-risk")).to_be_visible()
        self.assertFalse(self.visible("dashboard-error"))

    def test_empty_fleet(self):
        self.open_ok()
        expect(self.T("summary-open-exposures")).to_have_text("0")
        expect(self.T("summary-risk")).to_have_text("0")
        expect(self.T("summary-day")).to_have_text("0")
        self.assertEqual(self.rows(), [])

    def test_first_50_rows(self):
        rel(None, "libz", "1.0.0")
        adv("A1", None, "libz", [rng()], sev=10)
        for i in range(60):
            scan("e%02d" % i, [("plain", "libz", "1.0.0")], day=1)
        self.open_ok()
        expect(self.T("exposures").locator("> *")).to_have_count(50)
        api = call("GET", "/exposures?limit=50", OPS)[1]["exposures"]
        self.assertEqual(self.rows(), self.keys(api))
        expect(self.T("summary-open-exposures")).to_have_text("60")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--url" in args:
        i = args.index("--url")
        c.BASE = args[i + 1].rstrip("/")
        del args[i:i + 2]
    unittest.main(argv=[sys.argv[0]] + args, verbosity=2)
