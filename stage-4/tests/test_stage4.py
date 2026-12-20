"""Stage 4 acceptance tests: amendments/withdrawals, exploited `since`, exposures over time, late scans,
`known`, acceptances, failed upgrades, import of stage-3 exports. Black-box over HTTP; responses are
compared exactly as the service sent them."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_stage1_compat as c  # noqa: E402
from test_stage1_compat import FEED, SCAN, OPS, T1, T2, DEFAULT, rng, err  # noqa: E402

call = c._call


def reset(cfg=None):
    c.reset(cfg)


def many_deps(n, windows=None, team="t1", crit=1):
    cfg = json.loads(json.dumps(DEFAULT))
    cfg["deployments"] = [{"deployment_id": "e%02d" % i, "team_id": team, "criticality": crit,
                           "windows": windows or list(range(7))} for i in range(n)]
    return cfg


def rel(pkg, ver, day=0, eco=None, requires=None, **kw):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return call("POST", "/releases", FEED, b, **kw)


def adv(aid, pkg, ranges, sev=50, day=0, eco=None, **kw):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": 100, "day": day}
    if eco:
        b["ecosystem"] = eco
    return call("POST", "/advisories", FEED, b, **kw)


def scan(dep, entries, day=0, **kw):
    pk = []
    for e in entries:
        eco, p, v = e if len(e) == 3 else ("plain",) + tuple(e)
        pk.append({"ecosystem": eco, "package": p, "version": v})
    return call("POST", "/deployments/%s/scans" % dep, SCAN, {"day": day, "packages": pk}, **kw)


def amend(aid, day, ranges=None, severity=None, tok=FEED, **kw):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if severity is not None:
        b["severity"] = severity
    return call("POST", "/advisories/%s/amendments" % aid, tok, b, **kw)


def withdraw(aid, day, tok=FEED, **kw):
    return call("POST", "/advisories/%s/withdrawal" % aid, tok, {"day": day}, **kw)


def exploit(aid, day, since=None, tok=FEED, **kw):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    return call("POST", "/advisories/%s/exploited" % aid, tok, b, **kw)


def accept(dep_id, aid, until, day, tok=OPS, **kw):
    return call("POST", "/acceptances", tok, {"deployment_id": dep_id, "advisory_id": aid, "until": until, "day": day}, **kw)


def plan(day, slots, **kw):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots}, **kw)


def exps(q="", tok=OPS):
    return call("GET", "/exposures" + q, tok)


def summary(q="", tok=OPS):
    return call("GET", "/summary" + q, tok)


def dep(d, q="", tok=OPS):
    return call("GET", "/deployments/%s%s" % (d, q), tok)


def adv_get(aid):
    return call("GET", "/advisories/" + aid, OPS)


def short(resp):
    return [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in resp[1]["exposures"]]


class Base(unittest.TestCase):
    def setUp(self):
        reset()


# --------------------------------------------------------------------------- amendments / withdrawals
class TestAdvisoryRecord(Base):
    def test_new_fields_always_present(self):
        s, b = adv("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75, day=3)
        self.assertEqual(s, 201)
        self.assertEqual(b["advisory"], {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                         "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                                         "likelihood": 100, "published_day": 3, "exploited_day": None,
                                         "amended_day": None, "withdrawn_day": None})
        self.assertEqual(adv_get("A1")[1], b)

    def test_exposure_record_has_accepted_until(self):
        rel("libz", "1.0.0"); adv("A1", "libz", [rng()], sev=10)
        scan("d1", [("libz", "1.0.0")], day=1)
        e = exps()[1]["exposures"][0]
        self.assertEqual(e["accepted_until"], None)
        self.assertEqual(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day",
                                  "fix_by", "exploited", "overdue", "via", "accepted_until"})


class TestAmendments(Base):
    def setUp(self):
        reset(many_deps(2, crit=2))
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            rel("libz", v)
        adv("A1", "libz", [rng("1.0.0", "1.1.0")], sev=50, day=1)
        scan("e00", [("libz", "1.0.0")], day=2)
        scan("e01", [("libz", "1.2.0")], day=2)

    def test_lifecycle(self):
        self.assertEqual(short(exps()), [("e00", "A1", 2, 92)])
        s, b = amend("A1", 12, [rng("1.0.0", "1.3.0")], 85)
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"], {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                         "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}], "severity": 85,
                                         "likelihood": 100, "published_day": 1, "exploited_day": None,
                                         "amended_day": 12, "withdrawn_day": None})
        self.assertEqual(adv_get("A1")[1], b)
        # e01 now inside the range from day 12; fix-by uses the severity on the day read
        self.assertEqual(short(exps()), [("e00", "A1", 2, 32), ("e01", "A1", 12, 42)])
        self.assertEqual(short(exps("?as_of=11")), [("e00", "A1", 2, 92)])
        self.assertEqual(short(exps("?as_of=12")), [("e00", "A1", 2, 32), ("e01", "A1", 12, 42)])
        self.assertEqual(summary("?as_of=11")[1]["risk"], 2 * 50)
        self.assertEqual(summary("?as_of=12")[1]["risk"], 2 * 85 * 2)
        self.assertEqual(summary()[1], {"day": 12, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                                        "risk": 340})
        # severity-only amendment: ranges stay, fix-by moves, overdue is judged on the day read
        s, b = amend("A1", 15, severity=95)
        self.assertEqual((s, b["advisory"]["ranges"], b["advisory"]["severity"], b["advisory"]["amended_day"]),
                         (200, [{"introduced": "1.0.0", "fixed": "1.3.0"}], 95, 15))
        self.assertEqual(short(exps()), [("e00", "A1", 2, 9), ("e01", "A1", 12, 19)])
        e = exps()[1]["exposures"]
        self.assertEqual([x["overdue"] for x in e], [True, False])
        self.assertEqual(summary()[1], {"day": 15, "open_exposures": 2, "overdue": 1, "exploited_open": 0,
                                        "risk": 2 * 95 * 5 + 2 * 95})
        self.assertEqual(summary("?as_of=14")[1]["risk"], 340)
        self.assertEqual(short(exps("?as_of=14")), [("e00", "A1", 2, 32), ("e01", "A1", 12, 42)])
        # ranges-only amendment closes e01, widening reopens it as a new exposure
        amend("A1", 16, [rng("1.0.0", "1.1.0")])
        self.assertEqual(short(exps()), [("e00", "A1", 2, 9)])
        self.assertEqual(short(exps("?as_of=15"))[1][2], 12)
        self.assertEqual([x[0] for x in short(exps("?as_of=15"))], ["e00", "e01"])
        self.assertEqual(adv_get("A1")[1]["advisory"]["severity"], 95)
        amend("A1", 17, [rng("1.0.0", "1.3.0")])
        self.assertEqual(short(exps()), [("e00", "A1", 2, 9), ("e01", "A1", 17, 24)])
        self.assertEqual(short(exps("?as_of=16")), [("e00", "A1", 2, 9)])
        # withdrawal
        s, b = withdraw("A1", 20)
        self.assertEqual(s, 200)
        self.assertEqual((b["advisory"]["withdrawn_day"], b["advisory"]["amended_day"]), (20, 17))
        self.assertEqual(exps()[1], {"exposures": [], "has_more": False})
        self.assertEqual(short(exps("?as_of=19")), [("e00", "A1", 2, 9), ("e01", "A1", 17, 24)])
        self.assertEqual(summary()[1], {"day": 20, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        # a scan after the withdrawal opens nothing
        scan("e01", [("libz", "1.0.0")], day=21)
        self.assertEqual(exps()[1]["exposures"], [])
        # withdrawn: amend, withdraw, flag are 409 withdrawn
        err(self, amend("A1", 22, severity=10), 409, "withdrawn")
        err(self, withdraw("A1", 22), 409, "withdrawn")
        err(self, exploit("A1", 22), 409, "withdrawn")
        self.assertEqual(adv_get("A1")[1]["advisory"]["withdrawn_day"], 20)

    def test_amendment_closes_exposure_and_history_keeps_it(self):
        amend("A1", 5, [rng("1.1.0", "1.3.0")])        # e00 (1.0.0) falls out, e01 (1.2.0) comes in
        self.assertEqual(short(exps()), [("e01", "A1", 5, 95)])
        self.assertEqual(short(exps("?as_of=4")), [("e00", "A1", 2, 92)])
        self.assertEqual(short(exps("?as_of=5")), [("e01", "A1", 5, 95)])

    def test_validation_and_roles(self):
        ok = {"day": 5, "severity": 10}
        for tok in (OPS, SCAN, T1):
            err(self, call("POST", "/advisories/A1/amendments", tok, ok), 403, "forbidden")
            err(self, call("POST", "/advisories/A1/withdrawal", tok, {"day": 5}), 403, "forbidden")
        err(self, call("POST", "/advisories/A1/amendments", None, ok), 401, "unauthenticated")
        err(self, call("POST", "/advisories/none/amendments", FEED, ok), 404, "not_found")
        err(self, call("POST", "/advisories/none/withdrawal", FEED, {"day": 5}), 404, "not_found")
        err(self, call("POST", "/advisories/none/amendments", FEED, {"bad": 1}), 404, "not_found")   # path before body
        for bad in [{"day": 5}, {"severity": 10}, {"day": 5, "severity": 101}, {"day": 5, "severity": -1},
                    {"day": 5, "severity": 1.5}, {"day": 5, "severity": "9"}, {"day": 5, "ranges": []},
                    {"day": 5, "ranges": [rng()] * 11}, {"day": 5, "ranges": [rng("2.0.0", "1.0.0")]},
                    {"day": 5, "ranges": [rng("1.0.0", "1.0.0")]}, {"day": 5, "ranges": [rng("bad", None)]},
                    {"day": 5, "ranges": "x"}, {"day": 5, "severity": 1, "package": "other"},
                    {"day": 5, "severity": 1, "advisory_id": "A1"}, {"day": 5, "severity": 1, "likelihood": 5},
                    {"day": -1, "severity": 1}, {"day": "5", "severity": 1}, {"day": 5, "severity": 1, "x": 1},
                    {"day": 5, "ranges": [{"introduced": None}]}, {"day": 5, "ranges": None, "severity": None}]:
            with self.subTest(bad=bad):
                err(self, call("POST", "/advisories/A1/amendments", FEED, bad), 422, "validation_failed")
        for bad in [{}, {"day": -1}, {"day": "5"}, {"day": 5, "x": 1}, {"day": 5.5}, {"day": None}]:
            with self.subTest(bad=bad):
                err(self, call("POST", "/advisories/A1/withdrawal", FEED, bad), 422, "validation_failed")
        self.assertEqual(adv_get("A1")[1]["advisory"]["amended_day"], None)
        self.assertEqual(adv_get("A1")[1]["advisory"]["severity"], 50)

    def test_ranges_validated_in_advisory_ecosystem(self):
        rel("hz", "1.0", eco="heron")
        adv("H1", "hz", [rng("1.0", "2.0")], eco="heron", day=2)
        err(self, amend("H1", 3, [rng("1.0.0-rc.1", None)]), 422, "validation_failed")
        err(self, amend("H1", 3, [rng("1.0", "1.0.0")]), 422, "validation_failed")      # equal in heron
        self.assertEqual(amend("H1", 3, [rng("1.0.dev0", "1.0.post1")])[0], 200)

    def test_idempotency_and_stale(self):
        err(self, call("POST", "/advisories/A1/amendments", FEED, {"day": 5, "severity": 10}, key=None), 422, "validation_failed")
        err(self, call("POST", "/advisories/A1/withdrawal", FEED, {"day": 5}, key=None), 422, "validation_failed")
        r1 = amend("A1", 5, severity=10, key="AM1")
        self.assertEqual(r1[0], 200)
        rel("libz", "9.9.9", day=9)
        self.assertEqual(amend("A1", 5, severity=10, key="AM1"), r1)            # replay before stale_time
        err(self, amend("A1", 5, severity=11, key="AM1"), 409, "idempotency_key_reuse")
        err(self, withdraw("A1", 5, key="AM1"), 409, "idempotency_key_reuse")
        err(self, amend("A1", 8, severity=20), 409, "stale_time")
        err(self, withdraw("A1", 8), 409, "stale_time")
        self.assertEqual(adv_get("A1")[1]["advisory"]["severity"], 10)
        w1 = withdraw("A1", 10, key="WD1")
        self.assertEqual(w1[0], 200)
        self.assertEqual(withdraw("A1", 10, key="WD1"), w1)                      # not 409 withdrawn
        rel("libz", "9.9.10", day=11)
        self.assertEqual(withdraw("A1", 10, key="WD1"), w1)
        err(self, withdraw("A1", 12, key="WD2"), 409, "withdrawn")
        e1 = amend("A1", 12, severity=3, key="AM9")
        err(self, e1, 409, "withdrawn")
        self.assertEqual(amend("A1", 12, severity=3, key="AM9"), e1)
        err(self, amend("none", 12, severity=3), 404, "not_found")

    def test_stale_before_withdrawn_and_day_rule(self):
        withdraw("A1", 10)
        err(self, amend("A1", 9, severity=1), 409, "stale_time")
        err(self, amend("A1", 10, severity=1), 409, "withdrawn")
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 10)

    def test_refused_requests_do_not_raise_day(self):
        err(self, amend("A1", 50, severity=1000), 422, "validation_failed")
        withdraw("A1", 6)
        err(self, withdraw("A1", 50), 409, "withdrawn")
        self.assertEqual(summary()[1]["day"], 6)

    def test_withdrawn_advisory_in_plan_and_scan(self):
        rel("libz", "1.0.0", day=2)
        for v in ("1.1.0", "1.4.0"):
            rel("libz", v, day=2)
        withdraw("A1", 3)
        scan("e00", [("libz", "1.0.0")], day=3)
        self.assertEqual(plan(4, 5)[1]["plan"]["upgrades"], [])

    def test_amended_ranges_drive_plans(self):
        amend("A1", 5, [rng("1.0.0", "1.3.0")])
        ups = plan(6, 5)[1]["plan"]["upgrades"]
        by = {u["deployment_id"]: u["version"] for u in ups}
        self.assertEqual(by, {"e00": "1.3.0", "e01": "1.3.0"})        # oldest version outside the new range


# --------------------------------------------------------------------------- since
class TestSince(Base):
    def setUp(self):
        reset(many_deps(2, crit=2))
        rel("libz", "1.0.0")
        adv("A1", "libz", [rng()], sev=50, day=5)
        scan("e00", [("libz", "1.0.0")], day=10)

    def test_since_sets_exploited_day(self):
        s, b = exploit("A1", 30, 24)
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"]["exploited_day"], 24)
        self.assertEqual(adv_get("A1")[1]["advisory"]["exploited_day"], 24)
        self.assertEqual(summary()[1]["day"], 30)
        self.assertFalse(exps("?as_of=23")[1]["exposures"][0]["exploited"])
        self.assertTrue(exps("?as_of=24")[1]["exposures"][0]["exploited"])
        self.assertTrue(exps()[1]["exposures"][0]["exploited"])
        self.assertEqual(summary("?as_of=23")[1]["risk"], 2 * 50)
        self.assertEqual(summary("?as_of=23")[1]["exploited_open"], 0)
        self.assertEqual(summary("?as_of=24")[1]["risk"], 2 * 50 * 10)
        self.assertEqual(summary("?as_of=24")[1]["exploited_open"], 1)

    def test_without_since_uses_flag_day(self):
        s, b = exploit("A1", 30)
        self.assertEqual(b["advisory"]["exploited_day"], 30)
        self.assertFalse(exps("?as_of=29")[1]["exposures"][0]["exploited"])
        self.assertTrue(exps("?as_of=30")[1]["exposures"][0]["exploited"])

    def test_since_boundaries(self):
        adv("A2", "libz", [rng()], day=20)
        adv("A3", "libz", [rng()], day=25)
        adv("A4", "libz", [rng()], day=31)
        err(self, exploit("A2", 31, 19), 409, "before_publication")
        s, b = exploit("A2", 31, 20)                     # equal to published_day is fine
        self.assertEqual((s, b["advisory"]["exploited_day"]), (200, 20))
        s, b = exploit("A3", 31, 31)                     # since == the flag's day
        self.assertEqual((s, b["advisory"]["exploited_day"]), (200, 31))
        err(self, exploit("A4", 31, 0), 409, "before_publication")

    def test_since_validation(self):
        for bad in (32, 100, -1, 1.5, "24", True, [24], {"a": 1}):
            with self.subTest(since=bad):
                err(self, call("POST", "/advisories/A1/exploited", FEED, {"day": 31, "since": bad}), 422,
                    "validation_failed")
        err(self, call("POST", "/advisories/A1/exploited", FEED, {"day": 31, "since": 24, "x": 1}), 422, "validation_failed")
        self.assertEqual(adv_get("A1")[1]["advisory"]["exploited_day"], None)    # none of those flagged it

    def test_before_publication_state_error_order(self):
        err(self, exploit("none", 31, 1), 404, "not_found")
        rel("libz", "9.9.9", day=40)
        err(self, exploit("A1", 31, 24), 409, "stale_time")                       # stale before before_publication
        err(self, exploit("A1", 41, 1), 409, "before_publication")
        s, b = exploit("A1", 41, 6)
        self.assertEqual(s, 200)
        err(self, exploit("A1", 42, 7), 409, "already_exploited")

    def test_idempotent(self):
        r1 = exploit("A1", 30, 24, key="XS")
        self.assertEqual(exploit("A1", 30, 24, key="XS"), r1)
        err(self, exploit("A1", 30, 25, key="XS"), 409, "idempotency_key_reuse")

    def test_since_changes_as_of_weights_and_summary_known(self):
        exploit("A1", 30, 24)
        # what was known at the end of day 29: nothing about the exploit
        self.assertFalse(exps("?as_of=26&known=29")[1]["exposures"][0]["exploited"])
        self.assertTrue(exps("?as_of=26&known=30")[1]["exposures"][0]["exploited"])
        self.assertEqual(summary("?as_of=26&known=29")[1]["risk"], 100)
        self.assertEqual(summary("?as_of=26&known=30")[1]["risk"], 1000)


# --------------------------------------------------------------------------- late scans and known
class TestLateScans(Base):
    def build(self):
        reset(many_deps(2, crit=2))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=50, day=8)
        scan("e00", [("libz", "1.0.0")], day=10)
        rel("bump", "1.0.0", day=20)

    def test_window_of_14_days(self):
        self.build()
        err(self, scan("e01", [("libz", "1.0.0")], day=5), 409, "stale_time")      # 15 lower
        s, b = scan("e01", [("libz", "1.0.0")], day=6)                             # 14 lower
        self.assertEqual(s, 200)
        self.assertEqual(summary()[1]["day"], 20)                                  # highest day unchanged
        err(self, rel("other", "1.0.0", day=19), 409, "stale_time")               # others keep the rule
        err(self, adv("A9", "libz", [rng()], day=19), 409, "stale_time")
        err(self, amend("A1", 19, severity=1), 409, "stale_time")
        err(self, call("POST", "/deployments/e00/changes", OPS, {"day": 19, "criticality": 1}), 409, "stale_time")
        err(self, call("POST", "/freezes", OPS, {"deployment_id": "e00", "from": 19, "until": 19, "day": 19}), 409, "stale_time")

    def test_late_scan_rewrites_history_and_last_scan_day(self):
        self.build()
        self.assertEqual(short(exps()), [("e00", "A1", 10, 100)])
        self.assertEqual(scan("e01", [("libz", "1.0.0")], day=6)[0], 200)   # before the publication
        self.assertEqual(scan("e00", [("libz", "1.0.0")], day=9)[0], 200)
        self.assertEqual(short(exps()), [("e00", "A1", 9, 99), ("e01", "A1", 8, 98)])   # published day bounds the start
        self.assertEqual(dep("e00")[1]["deployment"]["last_scan_day"], 10)             # highest day among its scans
        self.assertEqual(dep("e01")[1]["deployment"]["last_scan_day"], 6)
        self.assertEqual(dep("e00", "?as_of=9")[1]["deployment"]["last_scan_day"], 9)
        self.assertEqual(dep("e00", "?as_of=9")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(dep("e01", "?as_of=7")[1]["deployment"]["last_scan_day"], 6)
        self.assertEqual(dep("e01", "?as_of=5")[1]["deployment"]["last_scan_day"], None)
        self.assertEqual(short(exps("?as_of=7")), [])
        self.assertEqual(short(exps("?as_of=8")), [("e01", "A1", 8, 98)])
        self.assertEqual(short(exps("?as_of=9")), [("e00", "A1", 9, 99), ("e01", "A1", 8, 98)])
        self.assertEqual(summary("?as_of=8")[1]["risk"], 100)
        self.assertEqual(summary("?as_of=9")[1]["risk"], 200)
        self.assertEqual(summary()[1], {"day": 20, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 200})

    def test_known(self):
        self.build()
        scan("e01", [("libz", "1.0.0")], day=6)
        scan("e00", [("libz", "1.0.0")], day=9)
        # known 20: every request; same as no known
        self.assertEqual(exps("?as_of=10&known=20"), exps("?as_of=10"))
        self.assertEqual(summary("?as_of=10&known=20"), summary("?as_of=10"))
        self.assertEqual(short(exps("?as_of=10&known=20")), [("e00", "A1", 9, 99), ("e01", "A1", 8, 98)])
        # known 10..19: before the first accepted request dated after known (the day-20 release)
        for k in (10, 15, 19):
            self.assertEqual(short(exps("?as_of=10&known=%d" % k)), [("e00", "A1", 10, 100)], k)
            self.assertEqual(summary("?as_of=10&known=%d" % k)[1],
                             {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 100}, k)
        # known 8: before the first request dated after 8 (the day-10 scan)
        self.assertEqual(exps("?as_of=8&known=8")[1], {"exposures": [], "has_more": False})
        self.assertEqual(exps("?as_of=8&known=19")[1], {"exposures": [], "has_more": False})
        self.assertEqual(short(exps("?as_of=8&known=20")), [("e01", "A1", 8, 98)])
        self.assertEqual(summary("?as_of=8&known=20")[1]["risk"], 100)
        self.assertEqual(summary("?as_of=9&known=19")[1]["open_exposures"], 0)
        # known = as_of is allowed
        self.assertEqual(exps("?as_of=20&known=20")[0], 200)
        self.assertEqual(exps("?as_of=0&known=0")[0], 200)

    def test_known_validation(self):
        self.build()
        for q in ["?known=19", "?known=20", "?as_of=10&known=9", "?as_of=10&known=21", "?as_of=10&known=x",
                  "?as_of=10&known=-1", "?as_of=10&known=1.5", "?as_of=10&known=", "?as_of=10&known=%5B1%5D",
                  "?as_of=21&known=21", "?as_of=x&known=20", "?as_of=-1&known=20"]:
            with self.subTest(q=q):
                err(self, exps(q), 422, "validation_failed")
                err(self, summary(q), 422, "validation_failed")
        self.assertEqual(exps("?as_of=10&known=10&ecosystem=plain&deployment_id=e00")[0], 200)
        err(self, exps("?as_of=10&known=10&limit=0"), 422, "validation_failed")
        err(self, exps("?as_of=10&known=10&deployment_id=none"), 404, "not_found")

    def test_known_with_other_params_and_team(self):
        self.build()
        scan("e01", [("libz", "1.0.0")], day=6)
        self.assertEqual(len(exps("?as_of=10&known=20", T1)[1]["exposures"]), 2)
        self.assertEqual(exps("?as_of=10&known=20", T2)[1]["exposures"], [])
        err(self, summary("?as_of=10&known=20", T1), 403, "forbidden")
        s, b = exps("?as_of=10&known=20&limit=1")
        self.assertEqual((len(b["exposures"]), b["has_more"]), (1, True))

    def test_late_scan_changes_only_until_later_scan(self):
        reset(many_deps(1))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=50, day=1)
        scan("e00", [("libz", "1.1.0")], day=10)
        scan("e00", [("libz", "1.1.0")], day=20)
        self.assertEqual(exps()[1]["exposures"], [])
        self.assertEqual(scan("e00", [("libz", "1.0.0")], day=15)[0], 200)     # late: runs 1.0.0 from 15 until 20
        self.assertEqual(exps()[1]["exposures"], [])                           # what runs now is still the day-20 scan
        self.assertEqual(dep("e00")[1]["deployment"]["packages"][0]["version"], "1.1.0")
        self.assertEqual(dep("e00")[1]["deployment"]["last_scan_day"], 20)
        self.assertEqual(short(exps("?as_of=17")), [("e00", "A1", 15, 105)])
        self.assertEqual(exps("?as_of=14")[1]["exposures"], [])
        self.assertEqual(exps("?as_of=20")[1]["exposures"], [])
        self.assertEqual(dep("e00", "?as_of=17")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(dep("e00", "?as_of=17")[1]["deployment"]["last_scan_day"], 15)
        self.assertEqual(dep("e00", "?as_of=12")[1]["deployment"]["last_scan_day"], 10)
        self.assertEqual(summary("?as_of=17")[1]["open_exposures"], 1)
        self.assertEqual(summary("?as_of=17&known=20")[1]["open_exposures"], 1)
        self.assertEqual(summary("?as_of=17&known=17")[1]["open_exposures"], 0)

    def test_late_scan_closes_earlier_exposure(self):
        reset(many_deps(1))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=50, day=1)
        scan("e00", [("libz", "1.0.0")], day=10)
        scan("e00", [("libz", "1.0.0")], day=20)
        self.assertEqual(short(exps()), [("e00", "A1", 10, 100)])
        scan("e00", [("libz", "1.1.0")], day=15)           # fixed between 15 and 20 only
        self.assertEqual(short(exps("?as_of=14")), [("e00", "A1", 10, 100)])
        self.assertEqual(exps("?as_of=15")[1]["exposures"], [])
        self.assertEqual(exps("?as_of=19")[1]["exposures"], [])
        self.assertEqual(short(exps("?as_of=20")), [("e00", "A1", 20, 110)])      # a new exposure from the day-20 scan
        self.assertEqual(short(exps()), [("e00", "A1", 20, 110)])

    def test_equal_day_scans_ordered_by_acceptance(self):
        reset(many_deps(1))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=50, day=1)
        scan("e00", [("libz", "1.1.0")], day=20)
        scan("e00", [("libz", "1.0.0")], day=20)
        self.assertEqual(dep("e00")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(short(exps()), [("e00", "A1", 20, 110)])
        scan("e00", [("libz", "1.1.0")], day=12)            # late: before both; does not change what runs now
        self.assertEqual(dep("e00")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(dep("e00")[1]["deployment"]["last_scan_day"], 20)

    def test_late_scan_validation_order(self):
        self.build()
        err(self, scan("e01", [("libz", "9.9.9")], day=6), 409, "unknown_release")
        err(self, scan("e01", [("libz", "9.9.9")], day=5), 409, "stale_time")
        err(self, call("POST", "/deployments/e01/scans", SCAN, {"day": 5, "packages": "x"}), 422, "validation_failed")
        r1 = scan("e01", [("libz", "1.0.0")], day=7, key="LS")
        self.assertEqual(scan("e01", [("libz", "1.0.0")], day=7, key="LS"), r1)
        rel("bump", "2.0.0", day=40)
        self.assertEqual(scan("e01", [("libz", "1.0.0")], day=7, key="LS"), r1)          # replay despite stale day

    def test_advisory_amended_late_is_not_rewritten_by_scan(self):
        # amendments apply from their own day; a late scan is evaluated against the advisory as of each moment
        reset(many_deps(1))
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            rel("libz", v)
        adv("A1", "libz", [rng("1.0.0", "1.1.0")], sev=50, day=1)
        amend("A1", 12, [rng("1.0.0", "1.2.0")])
        scan("e00", [("libz", "1.1.0")], day=14)                    # inside only after the amendment
        scan("e00", [("libz", "1.1.0")], day=13)                    # late, still after the amendment
        self.assertEqual(short(exps("?as_of=13"))[0][2], 13)
        scan("e00", [("libz", "1.1.0")], day=11)                    # late, before the amendment: not covered yet
        self.assertEqual(short(exps("?as_of=11")), [])
        self.assertEqual(short(exps("?as_of=12"))[0][2], 12)
        self.assertEqual(short(exps())[0][2], 12)

    def test_fix_by_uses_severity_on_day_read_with_late_scan(self):
        reset(many_deps(1))
        rel("libz", "1.0.0")
        adv("A1", "libz", [rng()], sev=50, day=1)
        amend("A1", 10, severity=95)
        scan("e00", [("libz", "1.0.0")], day=12)
        scan("e00", [("libz", "1.0.0")], day=5)                      # 7 lower than 12
        self.assertEqual(short(exps("?as_of=9")), [("e00", "A1", 5, 95)])          # severity 50 then: +90
        self.assertEqual(short(exps()), [("e00", "A1", 5, 12)])                    # severity 95 now: +7
        self.assertTrue(exps()[1]["exposures"][0]["overdue"] is False)            # 12 > 12 is false
        rel("bump", "1.0.0", day=13)
        self.assertTrue(exps()[1]["exposures"][0]["overdue"])


# --------------------------------------------------------------------------- acceptances
class TestAcceptances(Base):
    def setUp(self):
        reset(many_deps(2, crit=2))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=95, day=1)
        scan("e00", [("libz", "1.0.0")], day=2)
        scan("e01", [("libz", "1.0.0")], day=2)

    def test_create_and_effects(self):
        s, b = accept("e00", "A1", 20, 4)
        self.assertEqual((s, b), (201, {"acceptance": {"deployment_id": "e00", "advisory_id": "A1", "from": 4,
                                                       "until": 20}}))
        e = exps()[1]["exposures"]
        self.assertEqual([(x["deployment_id"], x["accepted_until"]) for x in e], [("e00", 20), ("e01", None)])
        self.assertEqual(summary()[1], {"day": 4, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 190})
        exploit("A1", 12)                                           # day 12 > fix_by 9
        e = exps()[1]["exposures"]
        self.assertEqual([(x["accepted_until"], x["overdue"], x["exploited"]) for x in e],
                         [(20, False, True), (None, True, True)])
        self.assertEqual(summary()[1], {"day": 12, "open_exposures": 2, "overdue": 1, "exploited_open": 2,
                                        "risk": 2 * 95 * 10 * 5})
        # a second acceptance: the highest until among those covering the day read
        accept("e00", "A1", 30, 13)
        self.assertEqual(exps()[1]["exposures"][0]["accepted_until"], 30)
        self.assertEqual(exps("?as_of=12")[1]["exposures"][0]["accepted_until"], 20)
        self.assertEqual(exps("?as_of=3")[1]["exposures"][0]["accepted_until"], None)
        self.assertEqual(exps("?as_of=4")[1]["exposures"][0]["accepted_until"], 20)
        self.assertEqual(summary("?as_of=3")[1]["risk"], 2 * 95 * 2)
        self.assertEqual(summary("?as_of=4")[1]["risk"], 190)
        # after until: not accepted any more
        rel("bump", "1.0.0", day=21)
        self.assertEqual(exps()[1]["exposures"][0]["accepted_until"], 30)
        rel("bump", "2.0.0", day=31)
        e = exps()[1]["exposures"]
        self.assertEqual([(x["accepted_until"], x["overdue"]) for x in e], [(None, True), (None, True)])
        self.assertEqual(summary()[1]["risk"], 2 * 2 * 95 * 10 * 5)
        self.assertEqual(exps("?as_of=30")[1]["exposures"][0]["accepted_until"], 30)
        self.assertFalse(exps("?as_of=30")[1]["exposures"][0]["overdue"])
        self.assertEqual(exps("?as_of=31")[1]["exposures"][0]["accepted_until"], None)

    def test_acceptance_from_equals_day_until_equals_day(self):
        s, b = accept("e00", "A1", 5, 5)
        self.assertEqual((s, b["acceptance"]), (201, {"deployment_id": "e00", "advisory_id": "A1", "from": 5, "until": 5}))
        rel("bump", "1.0.0", day=6)
        self.assertEqual(exps("?as_of=5")[1]["exposures"][0]["accepted_until"], 5)
        self.assertEqual(exps("?as_of=6")[1]["exposures"][0]["accepted_until"], None)

    def test_validation(self):
        base = {"deployment_id": "e00", "advisory_id": "A1", "until": 20, "day": 4}
        err(self, accept("e00", "A1", 3, 4), 422, "validation_failed")                # until < day
        for k in base:
            b = dict(base); del b[k]
            err(self, call("POST", "/acceptances", OPS, b), 422, "validation_failed")
        for k, v in [("until", "20"), ("until", 1.5), ("until", None), ("day", -1), ("day", True),
                     ("deployment_id", [1]), ("advisory_id", {"a": 1}), ("advisory_id", 5), ("until", [20])]:
            err(self, call("POST", "/acceptances", OPS, dict(base, **{k: v})), 422, "validation_failed")
        err(self, call("POST", "/acceptances", OPS, dict(base, x=1)), 422, "validation_failed")
        err(self, call("POST", "/acceptances", OPS, base, key=None), 422, "validation_failed")
        self.assertEqual(exps()[1]["exposures"][0]["accepted_until"], None)

    def test_roles_scoping_and_not_exposed(self):
        base = {"deployment_id": "e00", "advisory_id": "A1", "until": 20, "day": 4}
        err(self, call("POST", "/acceptances", None, base), 401, "unauthenticated")
        for tok in (FEED, SCAN):
            err(self, call("POST", "/acceptances", tok, base), 403, "forbidden")
        err(self, call("POST", "/acceptances", T2, base), 404, "not_found")                  # another team's
        err(self, call("POST", "/acceptances", T1, dict(base, deployment_id="nope")), 404, "not_found")
        err(self, call("POST", "/acceptances", OPS, dict(base, deployment_id="nope")), 404, "not_found")
        err(self, call("POST", "/acceptances", OPS, dict(base, advisory_id="nope")), 409, "not_exposed")
        self.assertEqual(call("POST", "/acceptances", T1, base)[0], 201)                      # a team, its own
        scan("e01", [("libz", "1.1.0")], day=5)
        err(self, accept("e01", "A1", 20, 5), 409, "not_exposed")                             # no open exposure now
        adv("A2", "libz", [rng("5.0.0", None)], day=5)
        err(self, accept("e00", "A2", 20, 5), 409, "not_exposed")                             # advisory covers nothing
        withdraw("A1", 6)
        err(self, accept("e00", "A1", 20, 6), 409, "not_exposed")                             # withdrawn: no open exposure

    def test_idempotent_and_stale(self):
        r1 = accept("e00", "A1", 20, 4, key="AC1")
        self.assertEqual(accept("e00", "A1", 20, 4, key="AC1"), r1)
        err(self, accept("e00", "A1", 21, 4, key="AC1"), 409, "idempotency_key_reuse")
        rel("bump", "1.0.0", day=9)
        self.assertEqual(accept("e00", "A1", 20, 4, key="AC1"), r1)
        err(self, accept("e01", "A1", 20, 5), 409, "stale_time")
        self.assertEqual(exps()[1]["exposures"][1]["accepted_until"], None)
        # not_exposed also replays
        e1 = accept("e00", "nope", 20, 9, key="AC2")
        err(self, e1, 409, "not_exposed")
        self.assertEqual(accept("e00", "nope", 20, 9, key="AC2"), e1)

    def test_team_sees_accepted_until(self):
        accept("e00", "A1", 20, 4, tok=T1)
        self.assertEqual(exps("", T1)[1]["exposures"][0]["accepted_until"], 20)
        self.assertEqual(exps("?as_of=4", T1)[1]["exposures"][0]["accepted_until"], 20)

    def test_accepted_exposure_after_close_and_reopen(self):
        accept("e00", "A1", 40, 4)
        scan("e00", [("libz", "1.1.0")], day=6)
        self.assertEqual([x["deployment_id"] for x in exps()[1]["exposures"]], ["e01"])
        scan("e00", [("libz", "1.0.0")], day=8)                 # a new exposure of the same pair, inside the window
        e = [x for x in exps()[1]["exposures"] if x["deployment_id"] == "e00"][0]
        self.assertEqual((e["opened_day"], e["accepted_until"]), (8, 40))


class TestAcceptancePlans(Base):
    def test_accepted_exposure_left_off_the_plan(self):
        reset(many_deps(2, crit=2))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=60, day=1)
        scan("e00", [("libz", "1.0.0")], day=2)
        scan("e01", [("libz", "1.0.0")], day=2)
        accept("e00", "A1", 10, 3)
        ups = plan(5, 5)[1]["plan"]["upgrades"]
        self.assertEqual([u["deployment_id"] for u in ups], ["e01"])          # policy: accepted left off the list
        ups = plan(11, 5)[1]["plan"]["upgrades"]                               # acceptance ran out on day 10
        self.assertEqual({u["deployment_id"] for u in ups}, {"e00", "e01"})

    def test_only_accepted_exposure_means_empty_plan_with_slots_free(self):
        reset(many_deps(1, crit=2))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=60, day=1)
        scan("e00", [("libz", "1.0.0")], day=2)
        accept("e00", "A1", 10, 3)
        self.assertEqual(plan(4, 3)[1]["plan"]["upgrades"], [])
        self.assertEqual(len(plan(11, 3)[1]["plan"]["upgrades"]), 1)

    def test_failed_upgrade_leaves_exposure_open_and_is_planned_again(self):
        reset(many_deps(1, crit=2))
        rel("libz", "1.0.0"); rel("libz", "1.1.0")
        adv("A1", "libz", [rng(None, "1.1.0")], sev=60, day=1)
        scan("e00", [("libz", "1.0.0")], day=2)
        self.assertEqual(len(plan(3, 1)[1]["plan"]["upgrades"]), 1)
        scan("e00", [("libz", "1.0.0")], day=3)           # the upgrade failed: the scan reports what ran before
        self.assertEqual(short(exps()), [("e00", "A1", 2, 92)])
        self.assertEqual(len(plan(4, 1)[1]["plan"]["upgrades"]), 1)
        scan("e00", [("libz", "1.1.0")], day=4)           # now it worked
        self.assertEqual(exps()[1]["exposures"], [])
        self.assertEqual(plan(5, 1)[1]["plan"]["upgrades"], [])


# --------------------------------------------------------------------------- import / export
class TestImportStage3(Base):
    @classmethod
    def load(cls):
        with open(os.path.join(HERE, "fixtures", "stage3_export.json")) as f:
            return json.load(f)

    def imp(self):
        fx = self.load()
        s, r = call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)
        self.assertEqual(s, 204, r)
        return fx

    @staticmethod
    def nn(o):
        if isinstance(o, dict):
            return {k: TestImportStage3.nn(v) for k, v in o.items()
                    if not (k in ("amended_day", "withdrawn_day", "accepted_until") and v is None)}
        if isinstance(o, list):
            return [TestImportStage3.nn(v) for v in o]
        return o

    def test_state_after_import(self):
        fx = self.imp()
        st = fx["state"]
        h = fx["highest_day"]
        self.assertEqual(self.nn(summary()[1]), st["summary"])
        self.assertEqual(self.nn(exps()[1]), st["exposures"])
        for k in ("d1", "d2", "d3"):
            self.assertEqual(dep(k)[1], st[k], k)
        self.assertEqual(adv_get("A1")[1]["advisory"], dict(st["adv1"]["advisory"], amended_day=None, withdrawn_day=None))
        self.assertEqual(adv_get("A2")[1]["advisory"], dict(st["adv2"]["advisory"], amended_day=None, withdrawn_day=None))
        self.assertEqual(dep("d1", "", fx["tokens"]["t1"])[1], st["team_d1"])
        self.assertEqual(self.nn(exps("?as_of=%d" % h)[1]), st["asof"])
        self.assertEqual(self.nn(summary("?as_of=%d" % h)[1]), st["sasof"])
        for e in exps()[1]["exposures"]:
            self.assertIsNone(e["accepted_until"])
        self.assertEqual(adv_get("A1")[1]["advisory"]["amended_day"], None)
        self.assertEqual(adv_get("A1")[1]["advisory"]["withdrawn_day"], None)

    def test_completed_responses_repeated_exactly(self):
        fx = self.imp()
        for r in fx["replays"]:
            s, b = call(r["method"], r["path"], r["token"], r["body"], key=r["key"])
            self.assertEqual((s, b), (r["status"], r["response"]), "replay %s %s key %s" % (r["method"], r["path"], r["key"]))

    def test_late_scan_floor_known_floor_and_continuation(self):
        fx = self.imp()
        h = fx["highest_day"]
        # a scan dated before the highest day of the document is stale, whatever the 14-day window
        err(self, scan("d3", [("libz", "1.0.0")], day=h - 1), 409, "stale_time")
        err(self, scan("d3", [("libz", "1.0.0")], day=h - 5), 409, "stale_time")
        self.assertEqual(scan("d3", [("libz", "1.0.0")], day=h)[0], 200)
        # known (and as_of) at least that day
        err(self, exps("?as_of=%d&known=%d" % (h - 1, h - 1)), 422, "validation_failed")
        err(self, exps("?as_of=%d&known=%d" % (h - 1, h)), 422, "validation_failed")
        self.assertEqual(exps("?as_of=%d&known=%d" % (h, h))[0], 200)
        # the window now works for later scans
        rel("bump", "1.0.0", day=h + 10)
        self.assertEqual(scan("d3", [("libz", "1.0.0")], day=h + 1)[0], 200)
        err(self, scan("d3", [("libz", "1.0.0")], day=h - 1), 409, "stale_time")
        self.assertEqual(summary()[1]["day"], h + 10)

    def test_stage4_features_on_imported_state(self):
        fx = self.imp()
        h = fx["highest_day"]
        s, b = amend("A1", h + 1, severity=95)
        self.assertEqual(s, 200)
        self.assertEqual((b["advisory"]["amended_day"], b["advisory"]["severity"], b["advisory"]["exploited_day"]),
                         (h + 1, 95, 5))
        e = [x for x in exps()[1]["exposures"] if x["advisory_id"] == "A1"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["via"], e["exploited"]), (4, 11, ["api"], True))
        self.assertEqual(accept("d1", "A2", h + 20, h + 1)[0], 201)
        self.assertEqual([x["accepted_until"] for x in exps("?ecosystem=heron")[1]["exposures"]], [h + 20])
        self.assertEqual(withdraw("A2", h + 2)[0], 200)
        self.assertEqual([x["advisory_id"] for x in exps()[1]["exposures"]], ["A1"])
        self.assertEqual(exps("?as_of=%d" % h)[1]["exposures"][1]["advisory_id"], "A2")

    def test_older_exports_still_import(self):
        for name in ("stage1_export.json", "stage2_export.json"):
            fx = json.load(open(os.path.join(HERE, "fixtures", name)))
            self.assertEqual(call("POST", "/_test/import", body=fx["export"], key=None, timeout=10)[0], 204, name)
            for r in fx["replays"]:
                s, b = call(r["method"], r["path"], r["token"], r["body"], key=r["key"])
                self.assertEqual((s, b), (r["status"], r["response"]), "%s %s" % (name, r["key"]))

    def test_import_garbage_changes_nothing(self):
        rel("keep", "1.0.0", day=2)
        for raw in ["{}", "[]", "nope", '{"export": {}}', "null"]:
            self.assertEqual(call("POST", "/_test/import", raw=raw, key=None, timeout=10)[0], 422, raw)
        err(self, rel("keep", "1.0.0", day=2), 409, "already_released")


class TestStage4Roundtrip(Base):
    def build(self):
        reset(many_deps(3, crit=2))
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            rel("libz", v)
        rel("api", "1.0.0", requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
        adv("A1", "libz", [rng(None, "1.1.0")], sev=50, day=8)
        adv("A2", "libz", [rng("1.1.0", "1.2.0")], sev=30, day=8)
        scan("e00", [("libz", "1.0.0"), ("api", "1.0.0")], day=10)
        scan("e01", [("libz", "1.1.0")], day=11)
        call("POST", "/deployments/e02/changes", OPS, {"day": 12, "criticality": 5}, key="CH")
        amend("A2", 13, severity=95, key="AM")
        exploit("A1", 20, 15, key="EXP")
        rel("bump", "1.0.0", day=20, key="BUMP")
        self.late = [scan("e02", [("libz", "1.0.0")], day=9, key="LATE1"),
                     scan("e00", [("libz", "1.0.0"), ("api", "1.0.0")], day=9, key="LATE2")]
        self.acc = accept("e00", "A1", 30, 20, key="ACC")
        withdraw("A2", 21, key="WD")
        plan(22, 3, key="PL")

    def grid(self):
        out = {}
        for a in range(0, 23, 3):
            for k in (None, a, 20, 22):
                if k is not None and k < a:
                    continue
                q = "?as_of=%d" % a + ("" if k is None else "&known=%d" % k)
                out[("e", a, k)] = exps(q)
                out[("s", a, k)] = summary(q)
        for a in (0, 9, 10, 12, 20, 22):
            out[("d", a)] = [dep(d, "?as_of=%d" % a) for d in ("e00", "e01", "e02")]
        out["now"] = (exps(), summary(), adv_get("A1"), adv_get("A2"), [dep(d) for d in ("e00", "e01", "e02")])
        return out

    def test_export_import_preserves_everything(self):
        self.build()
        before = self.grid()
        s, doc = call("GET", "/_test/export", key=None)
        self.assertEqual(s, 200)
        reset()
        self.assertEqual(call("POST", "/_test/import", body=doc, key=None, timeout=10)[0], 204)
        after = self.grid()
        for k in before:
            self.assertEqual(before[k], after[k], k)
        # replays
        self.assertEqual(scan("e02", [("libz", "1.0.0")], day=9, key="LATE1"), self.late[0])
        self.assertEqual(accept("e00", "A1", 30, 20, key="ACC"), self.acc)
        err(self, amend("A2", 22, severity=1), 409, "withdrawn")
        err(self, plan(22, 3), 409, "already_planned")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--url" in args:
        i = args.index("--url")
        c.BASE = args[i + 1].rstrip("/")
        del args[i:i + 2]
    unittest.main(argv=[sys.argv[0]] + args, verbosity=2)
