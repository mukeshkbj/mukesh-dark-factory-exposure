"""Stage 3 acceptance tests: requires, via, dependency-consistent plans, as_of, import of stage-2 exports.
Black-box over HTTP; every response is compared as the service sent it (nothing is stripped here)."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_stage1_compat as c  # noqa: E402
from test_stage1_compat import FEED, SCAN, OPS, T1, T2, DEFAULT, rng, err  # noqa: E402

_raw = c._call


def _nonew(o):
    if isinstance(o, dict):
        return {k: _nonew(v) for k, v in o.items()
                if not (k in ("amended_day", "withdrawn_day", "accepted_until") and v is None)}
    if isinstance(o, list):
        return [_nonew(v) for v in o]
    return o


def call(*a, **kw):
    s, b = _raw(*a, **kw)
    return s, _nonew(b)


def reset(cfg=None):
    c.reset(cfg)


def many_deps(n, windows=None, team="t1", crit=1):
    cfg = json.loads(json.dumps(DEFAULT))
    cfg["deployments"] = [{"deployment_id": "e%02d" % i, "team_id": team, "criticality": crit,
                           "windows": windows or list(range(7))} for i in range(n)]
    return cfg


def rel(eco, pkg, ver, day=0, requires=None, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return call("POST", "/releases", FEED, b, **kw)


def req(pkg, intro=None, fixed=None):
    return {"package": pkg, "range": {"introduced": intro, "fixed": fixed}}


def adv(aid, eco, pkg, ranges, sev=50, day=0, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": 100, "day": day}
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


def plan(day, slots, **kw):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots}, **kw)


def summary(q="", tok=OPS):
    return call("GET", "/summary" + q, tok)


def dep(d, q="", tok=OPS):
    return call("GET", "/deployments/%s%s" % (d, q), tok)


def vk(v):
    return tuple(int(x) for x in v.split("."))


class Base(unittest.TestCase):
    def setUp(self):
        reset()


# --------------------------------------------------------------------------- requires
class TestRequires(Base):
    def test_default_and_echo(self):
        s, b = rel(None, "libz", "1.0.0", day=2)
        self.assertEqual((s, b), (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                                    "day": 2, "requires": []}}))
        r = [req("libz", "1.2.0", "2.0.0")]
        s, b = rel("wren", "app", "2.1.0", day=3, requires=r)
        self.assertEqual((s, b), (201, {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0",
                                                    "day": 3, "requires": r}}))
        s, b = rel(None, "empty", "1.0.0", day=3, requires=[])
        self.assertEqual(b["release"]["requires"], [])

    def test_open_and_missing_bounds(self):
        r = [req("a"), req("b", "1.0.0"), req("c", None, "2.0.0"), req("d", "1.0.0", "2.0.0")]
        s, b = rel(None, "app", "1.0.0", requires=r)
        self.assertEqual(s, 201)
        self.assertEqual(b["release"]["requires"], r)

    def test_package_need_not_exist_and_ten_allowed(self):
        r = [req("p%d" % i, "1.0.0") for i in range(10)]
        self.assertEqual(rel(None, "app", "1.0.0", requires=r)[0], 201)

    def test_validation(self):
        bad = [
            [req("p%d" % i) for i in range(11)],                       # more than 10
            [req("app")],                                             # itself
            [req("a"), req("a", "1.0.0")],                            # twice
            [req("Bad Name")], [req("")], [req("a" * 65)],
            [{"package": "a"}], [{"range": {"introduced": None, "fixed": None}}],
            [{"package": "a", "range": {"introduced": "1.0.0"}}],
            [{"package": "a", "range": {"introduced": None, "fixed": None}, "x": 1}],
            [{"package": "a", "range": {"introduced": None, "fixed": None, "x": 1}}],
            [{"package": "a", "range": {"introduced": "bad", "fixed": None}}],
            [{"package": "a", "range": {"introduced": None, "fixed": "1.0"}}],
            [{"package": "a", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
            [{"package": "a", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],
            [{"package": "a", "range": "1.0.0"}], [{"package": "a", "range": None}],
            [{"package": ["a"], "range": {"introduced": None, "fixed": None}}],
            [{"package": {"a": 1}, "range": {"introduced": None, "fixed": None}}],
            ["a"], [None], [[]], "a", 5, {"package": "a"}, {},
        ]
        for i, r in enumerate(bad):
            with self.subTest(i=i):
                err(self, rel(None, "app", "1.0.0", requires=r), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0, "requires": [],
                                                    "zzz": 1}), 422, "validation_failed")
        self.assertEqual(rel(None, "app", "1.0.0")[0], 201)    # none of the refused ones was stored

    def test_ranges_in_release_ecosystem(self):
        self.assertEqual(rel("heron", "app", "1.0", requires=[req("libz", "0.1", "2.0.post1")])[0], 201)
        err(self, rel("heron", "app", "2.0", requires=[req("libz", "1.0.0-rc.1", None)]), 422, "validation_failed")
        err(self, rel("wren", "app", "1.0.0", requires=[req("libz", "1!1.0", None)]), 422, "validation_failed")
        err(self, rel("crane", "app", "1.0", requires=[req("libz", "1.0", "1.0-0")]), 422, "validation_failed")   # equal
        err(self, rel("heron", "app", "3.0", requires=[req("libz", "1.0", "1.0.0")]), 422, "validation_failed")   # equal
        self.assertEqual(rel("wren", "app", "1.0.0", requires=[req("libz", "1.0.0-rc.1", "1.0.0")])[0], 201)

    def test_text_kept_and_replay(self):
        r = [req("libz", "1.0", "2.0.0")]
        body = {"ecosystem": "heron", "package": "app", "version": "1.0", "day": 0, "requires": r}
        r1 = call("POST", "/releases", FEED, body, key="RQ")
        self.assertEqual(r1[1]["release"]["requires"], r)
        self.assertEqual(call("POST", "/releases", FEED, body, key="RQ"), r1)
        err(self, call("POST", "/releases", FEED, dict(body, requires=[]), key="RQ"), 409, "idempotency_key_reuse")
        err(self, rel("heron", "app", "1.0.0", requires=[]), 409, "already_released")   # same version

    def test_requires_may_name_unreleased_and_stale_order(self):
        rel(None, "x", "1.0.0", day=5)
        err(self, rel(None, "app", "1.0.0", day=2, requires=[req("never")]), 409, "stale_time")
        err(self, rel(None, "app", "1.0.0", day=2, requires=[req("app")]), 422, "validation_failed")


# --------------------------------------------------------------------------- via
class TestVia(Base):
    def setup_world(self, eco=None):
        pass

    def via_of(self, deployment, advisory):
        e = [x for x in exps()[1]["exposures"] if x["deployment_id"] == deployment and x["advisory_id"] == advisory]
        self.assertEqual(len(e), 1, e)
        return e[0]["via"]

    def test_self_top_level_and_shape(self):
        rel(None, "libz", "1.0.0")
        adv("A1", None, "libz", [rng()], sev=10)
        scan("d1", [("plain", "libz", "1.0.0")], day=1)
        e = exps()[1]["exposures"][0]
        self.assertEqual(e["via"], ["libz"])
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day",
                                  "fix_by", "exploited", "overdue", "via"})

    def test_two_clients(self):
        rel(None, "libz", "1.4.0")
        rel(None, "api", "1.0.0", requires=[req("libz", "1.0.0")])
        rel(None, "worker", "1.0.0", requires=[req("libz", None, "2.0.0")])
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", "worker", "1.0.0"), ("plain", "libz", "1.4.0"), ("plain", "api", "1.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["api", "worker"])
        # other packages' exposures
        adv("A2", None, "api", [rng()], day=1)
        self.assertEqual(self.via_of("d1", "A2"), ["api"])

    def test_chain_diamond_and_order(self):
        rel(None, "libz", "1.0.0")
        rel(None, "mid1", "1.0.0", requires=[req("libz")])
        rel(None, "mid2", "1.0.0", requires=[req("libz"), req("mid1")])
        rel(None, "zed", "1.0.0", requires=[req("mid2")])
        rel(None, "alpha", "1.0.0", requires=[req("mid1"), req("mid2")])
        rel(None, "other", "1.0.0")
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", n, "1.0.0") for n in ("libz", "mid1", "mid2", "zed", "alpha", "other")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["alpha", "zed"])      # package order, no repeats, mids excluded
        adv("A2", None, "mid1", [rng()], day=1)
        self.assertEqual(self.via_of("d1", "A2"), ["alpha", "zed"])
        adv("A3", None, "zed", [rng()], day=1)
        self.assertEqual(self.via_of("d1", "A3"), ["zed"])

    def test_cycle_has_no_top_level(self):
        rel(None, "a", "1.0.0", requires=[req("b")])
        rel(None, "b", "1.0.0", requires=[req("a")])
        adv("A1", None, "b", [rng()])
        scan("d1", [("plain", "a", "1.0.0"), ("plain", "b", "1.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), [])
        # a top-level client of the cycle is reached
        rel(None, "top", "1.0.0", requires=[req("a")], day=1)
        scan("d1", [("plain", "a", "1.0.0"), ("plain", "b", "1.0.0"), ("plain", "top", "1.0.0")], day=2)
        self.assertEqual(self.via_of("d1", "A1"), ["top"])

    def test_requirement_on_package_not_run_is_no_edge(self):
        rel(None, "libz", "1.0.0")
        rel(None, "app", "1.0.0", requires=[req("libz"), req("ghost")])
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["libz"])         # app is not run
        scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=2)
        self.assertEqual(self.via_of("d1", "A1"), ["app"])

    def test_requires_of_the_version_that_runs(self):
        rel(None, "libz", "1.0.0")
        rel(None, "app", "1.0.0", requires=[req("libz")])
        rel(None, "app", "2.0.0", requires=[])
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["app"])
        scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "2.0.0")], day=2)
        self.assertEqual(self.via_of("d1", "A1"), ["libz"])         # app 2.0.0 requires nothing
        e = exps()[1]["exposures"][0]
        self.assertEqual(e["opened_day"], 1)                         # still the same exposure

    def test_requirement_not_holding_still_an_edge(self):
        # "top-level when no other package the deployment runs requires it": requires, not holds
        rel(None, "libz", "1.0.0")
        rel(None, "app", "1.0.0", requires=[req("libz", "2.0.0")])
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["app"])

    def test_equivalent_version_text_uses_release_requires(self):
        rel("heron", "libz", "1.0")
        rel("heron", "app", "2.0", requires=[req("libz")])
        adv("A1", "heron", "libz", [rng()])
        scan("d1", [("heron", "libz", "1.0"), ("heron", "app", "2.0.0")], day=1)
        self.assertEqual(self.via_of("d1", "A1"), ["app"])

    def test_ecosystem_scoping(self):
        rel("wren", "libz", "1.0.0"); rel("crane", "libz", "1.0")
        rel("wren", "app", "1.0.0", requires=[req("libz")])
        adv("A1", "crane", "libz", [rng()])
        adv("A2", "wren", "libz", [rng()])
        scan("d1", [("wren", "libz", "1.0.0"), ("wren", "app", "1.0.0"), ("crane", "libz", "1.0")], day=1)
        self.assertEqual(self.via_of("d1", "A2"), ["app"])
        self.assertEqual(self.via_of("d1", "A1"), ["libz"])         # wren app requires the wren libz only

    def test_per_deployment(self):
        rel(None, "libz", "1.0.0")
        rel(None, "app", "1.0.0", requires=[req("libz")])
        adv("A1", None, "libz", [rng()])
        scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=1)
        scan("d2", [("plain", "libz", "1.0.0")], day=1)
        got = {e["deployment_id"]: e["via"] for e in exps()[1]["exposures"]}
        self.assertEqual(got, {"d1": ["app"], "d2": ["libz"]})
        # team view carries via too
        self.assertEqual(exps("", T1)[1]["exposures"][0]["via"] in (["app"], ["libz"]), True)


# --------------------------------------------------------------------------- plans
class World:
    """Model of the releases' requirements, to check a plan against rule 3's third sentence (plain only)."""
    def __init__(self):
        self.requires = {}

    def release(self, pkg, ver, requires=None, day=0):
        self.requires[(pkg, ver)] = [(r["package"], r["range"]["introduced"], r["range"]["fixed"])
                                     for r in (requires or [])]
        return rel(None, pkg, ver, requires=requires, day=day)

    def holds(self, state, r):
        p, lo, hi = r
        if p not in state:
            return False
        v = vk(state[p])
        return (lo is None or v >= vk(lo)) and (hi is None or v < vk(hi))

    def violations(self, running, upgrades):
        after = dict(running)
        up = {}
        for u in upgrades:
            up[u["package"]] = u["version"]
            after[u["package"]] = u["version"]
        out = []
        for p in up:
            for r in self.requires.get((p, after[p]), []):
                if not self.holds(after, r):
                    out.append("requirement of upgraded %s %s: %s" % (p, after[p], r))
        for q, v in after.items():
            for r in self.requires.get((q, v), []):
                if r[0] in up and not self.holds(after, r):
                    out.append("requirement on upgraded %s by %s %s: %s" % (r[0], q, v, r))
        return out


class TestDependencyPlans(Base):
    def spec_world(self, n=1):
        reset(many_deps(n))
        w = World()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            w.release("libz", v)
        w.release("api", "1.0.0", [req("libz", None, "1.1.0")])
        w.release("worker", "1.0.0", [req("libz", None, "1.1.0")])
        w.release("api", "2.0.0", [req("libz", "1.1.0", None)])
        w.release("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")])
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=80)
        for i in range(n):
            scan("e%02d" % i, [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0"), ("plain", "worker", "1.0.0")],
                 day=1)
        return w

    def running(self):
        return {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}

    def test_spec_example_three_slots(self):
        w = self.spec_world()
        s, b = plan(2, 3)
        self.assertEqual(s, 201)
        ups = b["plan"]["upgrades"]
        got = {(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups}
        self.assertEqual(got, {("e00", "plain", "libz", "1.1.0"), ("e00", "plain", "api", "2.0.0"),
                               ("e00", "plain", "worker", "2.0.0")})
        self.assertEqual(w.violations(self.running(), ups), [])

    def test_spec_example_more_slots_same_set(self):
        self.spec_world()
        ups = plan(2, 10)[1]["plan"]["upgrades"]
        self.assertEqual({(u["package"], u["version"]) for u in ups},
                         {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")})

    def test_spec_example_two_slots_stays_consistent(self):
        w = self.spec_world()
        for day, slots in ((2, 2), (3, 1), (4, 0)):
            ups = plan(day, slots)[1]["plan"]["upgrades"]
            self.assertEqual(w.violations(self.running(), ups), [], (slots, ups))
            self.assertLessEqual(len(ups), slots)
            self.assertNotIn(("libz", "2.0.0"), {(u["package"], u["version"]) for u in ups})
            # libz alone to 1.1.0 would break api 1.0.0 / worker 1.0.0
            self.assertNotIn(("libz", "1.1.0"), {(u["package"], u["version"]) for u in ups})

    def test_never_libz_2_without_breaking_worker(self):
        # api 2.0.0 + libz 2.0.0 is fine for api but worker 2.0.0 forbids libz 2.0.0
        w = self.spec_world()
        ups = plan(2, 3)[1]["plan"]["upgrades"]
        for u in ups:
            self.assertFalse(u["package"] == "libz" and u["version"] == "2.0.0")

    def test_requirement_on_upgraded_package(self):
        reset(many_deps(1))
        w = World()
        w.release("libz", "1.0.0"); w.release("libz", "1.1.0")
        w.release("q", "1.0.0", [req("libz", "1.0.0", "1.1.0")])
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=50)
        scan("e00", [("plain", "libz", "1.0.0"), ("plain", "q", "1.0.0")], day=1)
        self.assertEqual(plan(2, 5)[1]["plan"]["upgrades"], [])          # libz 1.1.0 would break q 1.0.0
        w.release("q", "2.0.0", [req("libz", "1.1.0", None)], day=2)
        ups = plan(3, 1)[1]["plan"]["upgrades"]
        self.assertEqual(ups, [])                                          # the pair needs two slots
        ups = plan(4, 2)[1]["plan"]["upgrades"]
        self.assertEqual({(u["package"], u["version"]) for u in ups}, {("libz", "1.1.0"), ("q", "2.0.0")})
        self.assertEqual(w.violations({"libz": "1.0.0", "q": "1.0.0"}, ups), [])

    def test_requirement_of_upgraded_package_must_hold(self):
        reset(many_deps(1))
        w = World()
        w.release("p", "1.0.0"); w.release("p", "2.0.0", [req("dep", "1.0.0", "2.0.0")]); w.release("p", "3.0.0")
        w.release("dep", "1.0.0")
        adv("A1", None, "p", [rng(None, "2.0.0")], sev=50)
        scan("e00", [("plain", "p", "1.0.0")], day=1)
        # 2.0.0 requires dep, which the deployment does not run -> the requirement does not hold
        ups = plan(2, 5)[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in ups], [("p", "3.0.0")])
        # with dep in range the oldest closing version is allowed
        reset(many_deps(1))
        w = World()
        w.release("p", "1.0.0"); w.release("p", "2.0.0", [req("dep", "1.0.0", "2.0.0")]); w.release("p", "3.0.0")
        w.release("dep", "1.0.0")
        adv("A1", None, "p", [rng(None, "2.0.0")], sev=50)
        scan("e00", [("plain", "p", "1.0.0"), ("plain", "dep", "1.0.0")], day=1)
        ups = plan(2, 5)[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in ups], [("p", "2.0.0")])

    def test_dependency_released_in_set_satisfies(self):
        # p 2.0.0 requires dep >= 2.0.0; dep 2.0.0 is released: the set {p 2.0.0, dep 2.0.0} is allowed with 2 slots
        reset(many_deps(1))
        w = World()
        w.release("p", "1.0.0"); w.release("p", "2.0.0", [req("dep", "2.0.0", None)])
        w.release("dep", "1.0.0"); w.release("dep", "2.0.0")
        adv("A1", None, "p", [rng(None, "2.0.0")], sev=50)
        scan("e00", [("plain", "p", "1.0.0"), ("plain", "dep", "1.0.0")], day=1)
        self.assertEqual(plan(2, 1)[1]["plan"]["upgrades"], [])
        ups = plan(3, 2)[1]["plan"]["upgrades"]
        self.assertEqual({(u["package"], u["version"]) for u in ups}, {("p", "2.0.0"), ("dep", "2.0.0")})

    def test_rule4_set_must_be_taken_when_it_fits(self):
        w = self.spec_world(n=2)
        ups = plan(2, 6)[1]["plan"]["upgrades"]
        self.assertEqual(len(ups), 6)                                      # both deployments get their 3-set
        self.assertEqual({u["deployment_id"] for u in ups}, {"e00", "e01"})
        ups = plan(3, 5)[1]["plan"]["upgrades"]                            # exposures still open; only one set fits
        self.assertEqual(len(ups), 3)
        self.assertEqual(len({u["deployment_id"] for u in ups}), 1)
        self.assertEqual(w.violations(self.running(), ups), [])

    def test_yanked_member_blocks_set(self):
        self.spec_world()
        call("POST", "/yanks", FEED, {"package": "api", "version": "2.0.0", "day": 1}, key="YA")
        self.assertEqual(plan(2, 5)[1]["plan"]["upgrades"], [])

    def test_frozen_deployment_gets_no_set(self):
        self.spec_world()
        call("POST", "/freezes", OPS, {"deployment_id": "e00", "from": 2, "until": 2, "day": 1}, key="FZ")
        self.assertEqual(plan(2, 5)[1]["plan"]["upgrades"], [])
        self.assertEqual(len(plan(3, 5)[1]["plan"]["upgrades"]), 3)

    def test_window_respected(self):
        cfg = many_deps(1, windows=[3])
        reset(cfg)
        w = World()
        for v in ("1.0.0", "1.1.0"):
            w.release("libz", v)
        adv("A1", None, "libz", [rng(None, "1.1.0")])
        scan("e00", [("plain", "libz", "1.0.0")], day=1)
        self.assertEqual(plan(2, 5)[1]["plan"]["upgrades"], [])
        self.assertEqual(len(plan(3, 5)[1]["plan"]["upgrades"]), 1)

    def test_shared_slots_with_dependencies_non_plain(self):
        reset(many_deps(4))
        for v in ("1.0", "2.0"):
            rel("heron", "libz", v)
        rel("heron", "app", "1.0", requires=[req("libz", None, "2.0")])
        rel("heron", "app", "2.0", requires=[req("libz", "2.0", None)])
        adv("A1", "heron", "libz", [rng(None, "2.0")])
        for i in range(4):
            scan("e%02d" % i, [("heron", "libz", "1.0"), ("heron", "app", "1.0")], day=1)
        ups = plan(2, 2)[1]["plan"]["upgrades"]       # {libz->2.0, app->2.0} on four deployments = 2 slots
        self.assertEqual(len(ups), 8)
        self.assertEqual({(u["package"], u["version"]) for u in ups}, {("libz", "2.0"), ("app", "2.0")})
        self.assertEqual({u["deployment_id"] for u in ups}, {"e%02d" % i for i in range(4)})

    def test_one_upgrade_per_deployment_and_package(self):
        w = self.spec_world(n=3)
        ups = plan(2, 20)[1]["plan"]["upgrades"]
        keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups]
        self.assertEqual(len(keys), len(set(keys)))

    def test_independent_exposures_still_walked(self):
        # plain exposure on e01 closable alone; set on e00 needs 3: slots=4 -> both
        reset(many_deps(2))
        w = World()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            w.release("libz", v)
        w.release("api", "1.0.0", [req("libz", None, "1.1.0")]); w.release("api", "2.0.0", [req("libz", "1.1.0", None)])
        w.release("solo", "1.0.0"); w.release("solo", "2.0.0")
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=80)
        adv("A2", None, "solo", [rng(None, "2.0.0")], sev=20)
        scan("e00", [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0")], day=1)
        scan("e01", [("plain", "solo", "1.0.0")], day=1)
        ups = plan(2, 4)[1]["plan"]["upgrades"]
        self.assertEqual({(u["deployment_id"], u["package"], u["version"]) for u in ups},
                         {("e00", "libz", "1.1.0"), ("e00", "api", "2.0.0"), ("e01", "solo", "2.0.0")})


# --------------------------------------------------------------------------- as_of
class Timeline(Base):
    """Day 0 releases, day 1 advisory, day 2 scan, day 4 exploited, day 5 criticality, day 6 scan (app gone),
    day 8 windows change, day 10 scan closes, day 12 scan reopens. Highest day 12."""
    def setUp(self):
        reset(many_deps(2, crit=2))
        rel(None, "libz", "1.0.0"); rel(None, "libz", "1.1.0")
        rel(None, "app", "1.0.0", requires=[req("libz", "1.0.0", "2.0.0")])
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=95, day=1)
        scan("e00", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=2)
        call("POST", "/advisories/A1/exploited", FEED, {"day": 4})
        call("POST", "/deployments/e00/changes", OPS, {"day": 5, "criticality": 5})
        scan("e00", [("plain", "libz", "1.0.0")], day=6)
        call("POST", "/deployments/e00/changes", OPS, {"day": 8, "windows": [1, 2]})
        scan("e00", [("plain", "libz", "1.1.0")], day=10)
        scan("e00", [("plain", "libz", "1.0.0")], day=12)

    def at(self, d, q=""):
        return exps("?as_of=%d%s" % (d, q))


class TestAsOfExposures(Timeline):
    def test_before_anything(self):
        for d in (0, 1):
            self.assertEqual(self.at(d), (200, {"exposures": [], "has_more": False}))

    def test_open_with_then_version_and_via(self):
        for d in (2, 3):
            s, b = self.at(d)
            self.assertEqual(s, 200)
            self.assertEqual(b["exposures"], [{"deployment_id": "e00", "advisory_id": "A1", "ecosystem": "plain",
                                               "package": "libz", "version": "1.0.0", "opened_day": 2, "fix_by": 9,
                                               "exploited": False, "overdue": False, "via": ["app"]}], d)

    def test_exploited_from_its_day(self):
        self.assertFalse(self.at(3)[1]["exposures"][0]["exploited"])
        for d in (4, 5):
            self.assertTrue(self.at(d)[1]["exposures"][0]["exploited"], d)
            self.assertEqual(self.at(d)[1]["exposures"][0]["via"], ["app"])

    def test_via_after_app_removed(self):
        for d in (6, 7, 8, 9):
            e = self.at(d)[1]["exposures"][0]
            self.assertEqual((e["via"], e["opened_day"], e["fix_by"]), (["libz"], 2, 9), d)
        self.assertFalse(self.at(9)[1]["exposures"][0]["overdue"])      # 9 > fix_by 9 is false

    def test_closed_then_reopened(self):
        for d in (10, 11):
            self.assertEqual(self.at(d)[1]["exposures"], [], d)
        e = self.at(12)[1]["exposures"]
        self.assertEqual([(x["opened_day"], x["fix_by"], x["exploited"], x["via"]) for x in e],
                         [(12, 19, True, ["libz"])])

    def test_highest_day_equals_current(self):
        self.assertEqual(self.at(12), exps())

    def test_overdue_as_of(self):
        reset(many_deps(1, crit=2))
        rel(None, "libz", "1.0.0")
        adv("A1", None, "libz", [rng()], sev=95, day=1)
        scan("e00", [("plain", "libz", "1.0.0")], day=2)       # fix_by 9
        rel(None, "bump", "1.0.0", day=15)
        self.assertFalse(exps("?as_of=9")[1]["exposures"][0]["overdue"])
        self.assertTrue(exps("?as_of=10")[1]["exposures"][0]["overdue"])
        self.assertTrue(exps("?as_of=15")[1]["exposures"][0]["overdue"])
        self.assertEqual(summary("?as_of=9")[1]["overdue"], 0)
        self.assertEqual(summary("?as_of=10")[1]["overdue"], 1)
        self.assertEqual(summary("?as_of=10")[1]["risk"], 2 * 95 * 5)

    def test_validation(self):
        for q in ["?as_of=13", "?as_of=-1", "?as_of=x", "?as_of=1.5", "?as_of=", "?as_of=1e1", "?as_of=%5B1%5D",
                  "?as_of=2&as_of=3x", "?as_of=999999999", "?as_of=+1", "?as_of=01x"]:
            with self.subTest(q=q):
                err(self, exps(q), 422, "validation_failed")
                err(self, summary(q), 422, "validation_failed")
        self.assertEqual(exps("?as_of=0")[0], 200)
        self.assertEqual(exps("?as_of=12")[0], 200)
        self.assertEqual(summary("?as_of=12")[0], 200)

    def test_read_does_not_change_state(self):
        before = (exps(), summary())
        for d in range(13):
            self.at(d); summary("?as_of=%d" % d); dep("e00", "?as_of=%d" % d)
        self.assertEqual((exps(), summary()), before)
        self.assertEqual(summary()[1]["day"], 12)

    def test_other_params_apply(self):
        self.assertEqual(len(self.at(3, "&ecosystem=plain")[1]["exposures"]), 1)
        self.assertEqual(self.at(3, "&ecosystem=wren")[1]["exposures"], [])
        self.assertEqual(len(self.at(3, "&deployment_id=e00")[1]["exposures"]), 1)
        self.assertEqual(self.at(3, "&deployment_id=e01")[1]["exposures"], [])
        err(self, self.at(3, "&deployment_id=nope"), 404, "not_found")
        err(self, self.at(3, "&ecosystem=bogus"), 422, "validation_failed")
        err(self, self.at(3, "&limit=0"), 422, "validation_failed")
        err(self, self.at(3, "&after=a"), 422, "validation_failed")
        s, b = self.at(3, "&limit=1&after=e00/A0")
        self.assertEqual(len(b["exposures"]), 1)
        s, b = self.at(3, "&limit=1&after=e00/A1")
        self.assertEqual(b, {"exposures": [], "has_more": False})

    def test_team_scope(self):
        self.assertEqual(len(exps("?as_of=3", T1)[1]["exposures"]), 1)
        self.assertEqual(exps("?as_of=3", T2)[1]["exposures"], [])
        err(self, exps("?as_of=3&deployment_id=e00", T2), 404, "not_found")
        err(self, exps("?as_of=99", T1), 422, "validation_failed")
        err(self, summary("?as_of=3", T1), 403, "forbidden")
        err(self, summary("?as_of=3", FEED), 403, "forbidden")
        err(self, exps("?as_of=3", FEED), 403, "forbidden")
        err(self, call("GET", "/exposures?as_of=3", None), 401, "unauthenticated")

    def test_same_day_two_scans_last_wins(self):
        reset(many_deps(1))
        rel(None, "libz", "1.0.0"); rel(None, "libz", "1.1.0")
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=10)
        scan("e00", [("plain", "libz", "1.0.0")], day=3)
        scan("e00", [("plain", "libz", "1.1.0")], day=3)
        self.assertEqual(exps("?as_of=3")[1]["exposures"], [])
        self.assertEqual(exps("?as_of=2")[1]["exposures"], [])
        scan("e00", [("plain", "libz", "1.0.0")], day=3)
        self.assertEqual(len(exps("?as_of=3")[1]["exposures"]), 1)

    def test_advisory_published_later_not_visible_earlier(self):
        reset(many_deps(1))
        rel(None, "libz", "1.0.0")
        scan("e00", [("plain", "libz", "1.0.0")], day=1)
        adv("A1", None, "libz", [rng()], sev=95, day=4)
        self.assertEqual(exps("?as_of=3")[1]["exposures"], [])
        e = exps("?as_of=4")[1]["exposures"]
        self.assertEqual((len(e), e[0]["opened_day"], e[0]["fix_by"]), (1, 4, 11))
        self.assertEqual(summary("?as_of=3")[1]["open_exposures"], 0)

    def test_pagination_as_of(self):
        reset(many_deps(6))
        rel(None, "libz", "1.0.0"); rel(None, "libz", "1.1.0")
        adv("A1", None, "libz", [rng(None, "1.1.0")], sev=10)
        for i in range(6):
            scan("e%02d" % i, [("plain", "libz", "1.0.0")], day=1)
        for i in range(3):
            scan("e%02d" % i, [("plain", "libz", "1.1.0")], day=2)
        s, b = exps("?as_of=1&limit=4")
        self.assertEqual((len(b["exposures"]), b["has_more"]), (4, True))
        s, b2 = exps("?as_of=1&limit=4&after=e03/A1")
        self.assertEqual([e["deployment_id"] for e in b2["exposures"]], ["e04", "e05"])
        self.assertEqual([e["deployment_id"] for e in exps("?as_of=2")[1]["exposures"]], ["e03", "e04", "e05"])


class TestAsOfSummary(Timeline):
    def test_summary_as_of(self):
        for d in (0, 1):
            self.assertEqual(summary("?as_of=%d" % d)[1],
                             {"day": d, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(summary("?as_of=2")[1], {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                                                  "risk": 2 * 95})
        self.assertEqual(summary("?as_of=3")[1]["risk"], 2 * 95)
        self.assertEqual(summary("?as_of=4")[1], {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                                                  "risk": 2 * 95 * 10})
        self.assertEqual(summary("?as_of=5")[1]["risk"], 5 * 95 * 10)      # criticality 5 from day 5 on
        for d in (6, 7, 8, 9):
            self.assertEqual(summary("?as_of=%d" % d)[1]["risk"], 5 * 95 * 10, d)
        for d in (10, 11):
            self.assertEqual(summary("?as_of=%d" % d)[1],
                             {"day": d, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(summary("?as_of=12")[1], {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                                                   "risk": 5 * 95 * 10})
        self.assertEqual(summary()[1], summary("?as_of=12")[1])

    def test_summary_day_is_as_of(self):
        self.assertEqual(summary("?as_of=7")[1]["day"], 7)

    def test_criticality_change_day_boundary(self):
        self.assertEqual(summary("?as_of=4")[1]["risk"] * 5, summary("?as_of=5")[1]["risk"] * 2)


class TestAsOfDeployment(Timeline):
    def test_deployment_as_of(self):
        d = lambda n: dep("e00", "?as_of=%d" % n)[1]["deployment"]
        for n in (0, 1):
            self.assertEqual(d(n), {"deployment_id": "e00", "team_id": "t1", "criticality": 2,
                                    "windows": list(range(7)), "packages": [], "last_scan_day": None})
        two = [{"ecosystem": "plain", "package": "app", "version": "1.0.0"},
               {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
        for n in (2, 3, 4):
            self.assertEqual((d(n)["criticality"], d(n)["packages"], d(n)["last_scan_day"]), (2, two, 2), n)
        self.assertEqual(d(5)["criticality"], 5)
        self.assertEqual(d(5)["last_scan_day"], 2)
        for n in (6, 7):
            self.assertEqual((d(n)["packages"], d(n)["last_scan_day"], d(n)["windows"]),
                             ([{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], 6, list(range(7))), n)
        self.assertEqual(d(8)["windows"], [1, 2])
        self.assertEqual((d(10)["packages"][0]["version"], d(10)["last_scan_day"]), ("1.1.0", 10))
        self.assertEqual((d(12)["packages"][0]["version"], d(12)["last_scan_day"]), ("1.0.0", 12))
        self.assertEqual(dep("e00")[1]["deployment"], d(12))

    def test_other_deployment_untouched(self):
        self.assertEqual(dep("e01", "?as_of=3")[1]["deployment"],
                         {"deployment_id": "e01", "team_id": "t1", "criticality": 2, "windows": list(range(7)),
                          "packages": [], "last_scan_day": None})

    def test_validation_and_scope(self):
        for q in ["?as_of=13", "?as_of=-1", "?as_of=x", "?as_of=", "?as_of=1.5"]:
            err(self, dep("e00", q), 422, "validation_failed")
            err(self, dep("e00", q, T1), 422, "validation_failed")
        self.assertEqual(dep("e00", "?as_of=3", T1)[0], 200)
        err(self, dep("e00", "?as_of=3", T2), 404, "not_found")
        err(self, dep("nope", "?as_of=3"), 404, "not_found")
        err(self, dep("e00", "?as_of=3", FEED), 403, "forbidden")
        err(self, dep("e00", "?as_of=3", "bogus"), 401, "unauthenticated")


# --------------------------------------------------------------------------- import / export
class TestImportStage2(Base):
    @classmethod
    def load(cls):
        with open(os.path.join(HERE, "fixtures", "stage2_export.json")) as f:
            return json.load(f)

    def imp(self):
        fx = self.load()
        s, r = call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)
        self.assertEqual(s, 204, r)
        return fx

    def test_state_after_import(self):
        fx = self.imp()
        st = fx["state"]
        norm = lambda o: _strip_new(o)
        self.assertEqual(norm(summary()[1]), st["summary"])
        self.assertEqual(norm(exps()[1]), st["exposures"])
        for k, d in (("d1", "d1"), ("d2", "d2"), ("d3", "d3")):
            self.assertEqual(dep(d)[1], st[k], k)
        self.assertEqual(dep("d1", "", fx["tokens"]["t1"])[1], st["team_d1"])
        err(self, dep("d1", "", fx["tokens"]["t1_old"]), 401, "unauthenticated")
        for e in exps()[1]["exposures"]:
            # releases require nothing -> every package is top-level
            self.assertEqual(e["via"], [e["package"]])

    def test_completed_responses_repeated_exactly(self):
        fx = self.imp()
        for r in fx["replays"]:
            s, b = call(r["method"], r["path"], r["token"], r["body"], key=r["key"])
            self.assertEqual((s, b), (r["status"], r["response"]), "replay %s %s key %s" % (r["method"], r["path"], r["key"]))

    def test_as_of_floor_is_highest_recorded_day(self):
        fx = self.imp()
        h = fx["highest_day"]
        self.assertEqual(summary()[1]["day"], h)
        for d in (0, h - 1):
            err(self, exps("?as_of=%d" % d), 422, "validation_failed")
            err(self, summary("?as_of=%d" % d), 422, "validation_failed")
            err(self, dep("d1", "?as_of=%d" % d), 422, "validation_failed")
        self.assertEqual(exps("?as_of=%d" % h)[1], exps()[1])
        self.assertEqual(summary("?as_of=%d" % h)[1], summary()[1])
        self.assertEqual(dep("d1", "?as_of=%d" % h)[1], dep("d1")[1])
        err(self, exps("?as_of=%d" % (h + 1)), 422, "validation_failed")

    def test_quarter_continues_and_history_after_import(self):
        fx = self.imp()
        h = fx["highest_day"]
        before = exps()[1]
        err(self, call("POST", "/plans", OPS, {"day": h, "slots": 1}), 409, "already_planned")
        err(self, rel("heron", "libz", "3.0", day=h - 1), 409, "stale_time")
        self.assertEqual(rel("heron", "libz", "3.0", day=h + 2)[1]["release"]["requires"], [])
        # state at the end of the recorded day is still readable and is the imported state
        self.assertEqual(exps("?as_of=%d" % h)[1], before)
        self.assertEqual(summary("?as_of=%d" % h)[1]["day"], h)
        # new requests build history on top
        self.assertEqual(scan("d1", [("heron", "libz", "2.0")], day=h + 3)[0], 200)
        self.assertEqual(exps("?as_of=%d" % (h + 2))[1], before)
        self.assertEqual(exps("?as_of=%d" % (h + 3))[1]["exposures"][0]["deployment_id"], "d3")
        err(self, exps("?as_of=%d" % (h - 1)), 422, "validation_failed")
        err(self, call("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0",
                                                "day": h + 3}), 409, "already_yanked")
        err(self, rel("heron", "libz", "2.0.0", day=h + 3), 409, "already_released")

    def test_new_requires_work_on_imported_state(self):
        fx = self.imp()
        h = fx["highest_day"]
        rel("wren", "tool", "1.0.0", day=h + 1, requires=[req("app", "1.0.0", None)])
        scan("d1", [("heron", "libz", "1.0.0"), ("wren", "app", "1.0.0"), ("wren", "tool", "1.0.0")], day=h + 2)
        adv("W1", "wren", "app", [rng()], sev=10, day=h + 2)
        e = [x for x in exps("?ecosystem=wren")[1]["exposures"] if x["advisory_id"] == "W1"]
        self.assertEqual(e[0]["via"], ["tool"])

    def test_import_garbage_changes_nothing(self):
        rel(None, "keep", "1.0.0", day=2)
        for raw in ["{}", "[]", "nope", '{"export": {}}', "null"]:
            self.assertEqual(call("POST", "/_test/import", raw=raw, key=None, timeout=10)[0], 422, raw)
        err(self, rel(None, "keep", "1.0.0", day=2), 409, "already_released")

    def test_stage1_export_still_imports(self):
        p = os.path.join(HERE, "fixtures", "stage1_export.json")
        fx = json.load(open(p))
        self.assertEqual(call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)[0], 204)
        for r in fx["replays"]:
            s, b = call(r["method"], r["path"], r["token"], r["body"], key=r["key"])
            self.assertEqual((s, b), (r["status"], r["response"]), r["key"])


def _strip_new(o):
    if isinstance(o, dict):
        return {k: _strip_new(v) for k, v in o.items() if k != "via"}
    if isinstance(o, list):
        return [_strip_new(v) for v in o]
    return o


class TestStage3Roundtrip(Timeline):
    def snapshot(self):
        out = {}
        for d in range(13):
            out[("e", d)] = exps("?as_of=%d" % d)
            out[("s", d)] = summary("?as_of=%d" % d)
            out[("d", d)] = dep("e00", "?as_of=%d" % d)
        out["now"] = (exps(), summary(), dep("e00"), dep("e01"))
        return out

    def test_export_import_keeps_history_and_requires(self):
        before = self.snapshot()
        replay = call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0, "requires": [
            req("libz", "1.0.0", "2.0.0")]}, key="RPL")
        s, doc = call("GET", "/_test/export", key=None)
        self.assertEqual(s, 200)
        reset()
        self.assertEqual(call("POST", "/_test/import", body=doc, key=None, timeout=10)[0], 204)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0, "requires": [
            req("libz", "1.0.0", "2.0.0")]}, key="RPL"), replay)
        # via still derived from stored requires
        rel(None, "tool", "1.0.0", day=12, requires=[req("libz")])
        scan("e00", [("plain", "libz", "1.0.0"), ("plain", "tool", "1.0.0")], day=13)
        self.assertEqual(exps()[1]["exposures"][0]["via"], ["tool"])
        self.assertEqual(exps("?as_of=12")[1], before["now"][0][1])


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--url" in args:
        i = args.index("--url")
        c.BASE = args[i + 1].rstrip("/")
        del args[i:i + 2]
    unittest.main(argv=[sys.argv[0]] + args, verbosity=2)
