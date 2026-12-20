"""Stage-1 requirements still applying in stage 2 (ecosystem keys of "plain" are stripped from
responses before comparing; stage-2 specifics are in test_stage2.py).
Original docstring: Acceptance tests for exposure stage 1, black-box over HTTP.

Run:  python tests/test_acceptance.py --url http://127.0.0.1:PORT   (or EXPOSURE_URL=...)
Python 3 stdlib only. Every request has a 5 s timeout.
Test classes named *Policy* cover the non-mandatory starting policy (spec 14).
"""
import json
import os
import sys
import unittest
import urllib.error
import urllib.request
import itertools

BASE = os.environ.get("EXPOSURE_URL", "http://127.0.0.1:8080").rstrip("/")
TIMEOUT = 5
_ctr = itertools.count(1)

FEED, SCAN, OPS, T1, T2 = "tok-feed", "tok-scan", "tok-ops", "tok-t1", "tok-t2"


_NEW = ("amended_day", "withdrawn_day", "accepted_until")


def _nonew(o):
    if isinstance(o, dict):
        return {k: _nonew(v) for k, v in o.items() if not (k in _NEW and v is None)}
    if isinstance(o, list):
        return [_nonew(v) for v in o]
    return o


def _strip(o):
    if isinstance(o, dict):
        return {k: _strip(v) for k, v in o.items()
                if not (k == "ecosystem" and v == "plain") and k != "via" and not (k == "requires" and v == [])
                and not (k in _NEW and v is None)}
    if isinstance(o, list):
        return [_strip(v) for v in o]
    return o


def call(*a, **kw):
    s, b = _call(*a, **kw)
    return s, _strip(b)


def _call(method, path, token=None, body=None, key="auto", headers=None, raw=None, timeout=TIMEOUT):
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    if key == "auto":
        key = "k%d-%d" % (os.getpid(), next(_ctr)) if method == "POST" else None
    if key is not None:
        h["Idempotency-Key"] = key
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read().decode()
            return r.status, (json.loads(txt) if txt else None)
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try:
            return e.code, json.loads(txt) if txt else None
        except ValueError:
            return e.code, txt


DEFAULT = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}


def reset(cfg=None):
    s, b = call("POST", "/_test/reset", body=cfg or DEFAULT, key=None, timeout=10)
    assert s == 204, (s, b)


def release(pkg, ver, day=0, token=FEED, **kw):
    return call("POST", "/releases", token, {"package": pkg, "version": ver, "day": day}, **kw)


def advisory(aid, pkg, ranges, sev=50, lik=100, day=0, token=FEED, **kw):
    return call("POST", "/advisories", token, {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                               "severity": sev, "likelihood": lik, "day": day}, **kw)


def scan(dep, pkgs, day=0, token=SCAN, **kw):
    return call("POST", "/deployments/%s/scans" % dep, token,
                {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, **kw)


def exposures(token=OPS, q=""):
    return call("GET", "/exposures" + q, token)


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


def err(tc, resp, status, code):
    s, b = resp
    tc.assertEqual(s, status, resp)
    tc.assertIsInstance(b, dict, resp)
    tc.assertEqual(b["error"]["code"], code, resp)
    tc.assertIsInstance(b["error"]["message"], str)


class Base(unittest.TestCase):
    def setUp(self):
        reset()


class TestHealthReset(Base):
    def test_health(self):
        s, _ = call("GET", "/health", key=None)
        self.assertEqual(s, 200)

    def test_reset_clears_everything(self):
        release("p", "1.0.0", day=5)
        advisory("A1", "p", [rng(None, None)], day=5)
        scan("d1", [("p", "1.0.0")], day=6)
        reset()
        self.assertEqual(exposures()[1]["exposures"], [])
        s, b = call("GET", "/advisories/A1", OPS)
        self.assertEqual(s, 404)
        # highest accepted day is 0 again; release for day 0 accepted
        self.assertEqual(release("p", "1.0.0", day=0)[0], 201)
        s, b = call("GET", "/deployments/d1", OPS)
        self.assertIsNone(b["deployment"]["last_scan_day"])
        self.assertEqual(b["deployment"]["packages"], [])
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 0)

    def test_reset_returns_204_and_replaces_tokens(self):
        cfg = dict(DEFAULT, ops_token="other-ops")
        reset(cfg)
        err(self, call("GET", "/summary", OPS), 401, "unauthenticated")
        self.assertEqual(call("GET", "/summary", "other-ops")[0], 200)

    def test_reset_invalid_bodies_change_nothing(self):
        release("p", "1.0.0")
        bad = []
        c = json.loads(json.dumps(DEFAULT))
        bad.append(dict(c, extra=1))
        bad.append({k: v for k, v in c.items() if k != "ops_token"})
        x = json.loads(json.dumps(c)); x["deployments"][0]["criticality"] = 6; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["criticality"] = 0; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["criticality"] = "3"; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["windows"] = []; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["windows"] = [1, 1]; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["windows"] = [7]; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["windows"] = [-1]; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["team_id"] = "nope"; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][1]["deployment_id"] = "d1"; bad.append(x)
        x = json.loads(json.dumps(c)); x["teams"][1]["team_id"] = "t1"; bad.append(x)
        x = json.loads(json.dumps(c)); x["teams"][1]["token"] = T1; bad.append(x)
        x = json.loads(json.dumps(c)); x["feed_token"] = T1; bad.append(x)
        x = json.loads(json.dumps(c)); x["feed_token"] = ""; bad.append(x)
        x = json.loads(json.dumps(c)); x["deployments"][0]["extra"] = 1; bad.append(x)
        x = json.loads(json.dumps(c)); x["teams"][0]["extra"] = 1; bad.append(x)
        x = json.loads(json.dumps(c)); x["teams"] = "no"; bad.append(x)
        for i, b in enumerate(bad):
            s, r = call("POST", "/_test/reset", body=b, key=None, timeout=10)
            self.assertEqual(s, 422, (i, r))
            self.assertEqual(r["error"]["code"], "validation_failed")
        s, r = call("POST", "/_test/reset", raw="{not json", key=None)
        self.assertEqual(s, 422)
        # state unchanged: release still present (duplicate refused)
        err(self, release("p", "1.0.0"), 409, "already_released")


class TestAuth(Base):
    def test_missing_and_unknown_token(self):
        for m, p in [("GET", "/summary"), ("GET", "/exposures"), ("GET", "/deployments/d1"),
                     ("GET", "/advisories/A1"), ("POST", "/releases"), ("POST", "/plans")]:
            err(self, call(m, p, None, {} if m == "POST" else None), 401, "unauthenticated")
            err(self, call(m, p, "bogus", {} if m == "POST" else None), 401, "unauthenticated")

    def test_malformed_auth_header(self):
        s, b = call("GET", "/summary", headers={"Authorization": "Token " + OPS})
        self.assertEqual(s, 401)

    def test_unknown_token_beats_unknown_path_id(self):
        err(self, call("GET", "/deployments/nope", "bogus"), 401, "unauthenticated")

    def test_role_forbidden(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        for tok in (SCAN, OPS, T1):
            err(self, call("POST", "/releases", tok, body), 403, "forbidden")
        adv = {"advisory_id": "A", "package": "p", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}
        for tok in (SCAN, OPS, T1):
            err(self, call("POST", "/advisories", tok, adv), 403, "forbidden")
            err(self, call("POST", "/advisories/A/exploited", tok, {"day": 1}), 403, "forbidden")
        for tok in (FEED, OPS, T1):
            err(self, call("POST", "/deployments/d1/scans", tok, {"day": 0, "packages": []}), 403, "forbidden")
        for tok in (FEED, SCAN, T1):
            err(self, call("POST", "/plans", tok, {"day": 0, "slots": 1}), 403, "forbidden")
            err(self, call("POST", "/deployments/d1/changes", tok, {"day": 0, "criticality": 2}), 403, "forbidden")
            err(self, call("POST", "/tokens", tok, {"team_id": "t1", "token": "zz", "day": 0}), 403, "forbidden")
            err(self, call("GET", "/summary", tok), 403, "forbidden")
            err(self, call("GET", "/advisories/A", tok), 403, "forbidden")
        for tok in (FEED, SCAN):
            err(self, call("GET", "/deployments/d1", tok), 403, "forbidden")
            err(self, call("GET", "/exposures", tok), 403, "forbidden")

    def test_role_check_precedes_path_and_body(self):
        err(self, call("POST", "/deployments/nope/scans", FEED, {"bad": 1}), 403, "forbidden")
        err(self, call("POST", "/plans", T1, {"bad": 1}), 403, "forbidden")

    def test_path_id_precedes_body(self):
        err(self, call("POST", "/deployments/nope/scans", SCAN, {"bad": 1}), 404, "not_found")
        err(self, call("POST", "/advisories/nope/exploited", FEED, {"bad": 1}), 404, "not_found")
        err(self, call("POST", "/deployments/nope/changes", OPS, {"bad": 1}), 404, "not_found")

    def test_idempotency_header_after_path(self):
        # key missing is a body-level 422; unknown path id is 404 first
        err(self, call("POST", "/deployments/nope/scans", SCAN, {"day": 0, "packages": []}, key=None), 404, "not_found")

    def test_team_cannot_see_other_team(self):
        scan("d3", [], day=1)
        err(self, call("GET", "/deployments/d3", T1), 404, "not_found")
        err(self, call("GET", "/exposures?deployment_id=d3", T1), 404, "not_found")
        s, b = call("GET", "/deployments/d1", T1)
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"]["deployment_id"], "d1")
        self.assertEqual(call("GET", "/deployments/d3", T2)[0], 200)
        self.assertEqual(call("GET", "/deployments/d3", OPS)[0], 200)

    def test_unknown_deployment_404_for_every_reader(self):
        err(self, call("GET", "/deployments/zzz", OPS), 404, "not_found")
        err(self, call("GET", "/deployments/zzz", T1), 404, "not_found")
        err(self, call("GET", "/advisories/zzz", OPS), 404, "not_found")


class TestVersionsAndNames(Base):
    def test_invalid_versions(self):
        for v in ["01.0.0", "1.0", "1.0.0.0", "a.b.c", "1.0.0-rc1", "1234567890.0.0", "0.1234567890.0",
                  " 1.0.0", "1.0.0 ", "1..0", "-1.0.0", "1.0.+1", "", "v1.0.0", "1.00.0", "1.0.00"]:
            err(self, release("p", v), 422, "validation_failed")
        for v in [1, None, True, ["1.0.0"], 1.0]:
            err(self, release("p", v), 422, "validation_failed")

    def test_valid_versions(self):
        for v in ["0.0.0", "999999999.999999999.999999999", "10.20.30", "0.10.0"]:
            self.assertEqual(release("p", v)[0], 201, v)

    def test_package_names(self):
        for n in ["A", "-a", "", "a_b", "a.b", "a" * 65, " a", "a b", "é", "a/b"]:
            err(self, release(n, "1.0.0"), 422, "validation_failed")
        for n in ["a", "0", "a-b", "a" * 64, "9x-"]:
            self.assertEqual(release(n, "1.0.0")[0], 201, n)

    def test_numeric_version_order_in_ranges(self):
        release("p", "1.9.0"); release("p", "1.10.0")
        advisory("A1", "p", [rng("1.0.0", "1.10.0")])
        scan("d1", [("p", "1.9.0")], day=1)
        scan("d2", [("p", "1.10.0")], day=1)
        ex = exposures()[1]["exposures"]
        self.assertEqual([(e["deployment_id"]) for e in ex], ["d1"])

    def test_ids(self):
        for i in ["", "a b", "a/b", "x" * 65, "é", "a#b"]:
            err(self, advisory(i, "p", [rng()]), 422, "validation_failed")
        for i in ["A.b:c_d-1", "x" * 64, "0"]:
            self.assertEqual(advisory(i, "p", [rng()])[0], 201, i)


class TestDays(Base):
    def test_day_validation(self):
        for d in [-1, 1.5, "1", None, True, [0]]:
            err(self, call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": d}),
                422, "validation_failed")
        err(self, call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0"}), 422, "validation_failed")

    def test_stale_time(self):
        self.assertEqual(release("p", "1.0.0", day=10)[0], 201)
        err(self, release("p", "1.1.0", day=9), 409, "stale_time")
        # nothing changed: release not stored
        self.assertEqual(release("p", "1.1.0", day=10)[0], 201)

    def test_equal_day_ok(self):
        self.assertEqual(release("p", "1.0.0", day=10)[0], 201)
        self.assertEqual(release("p", "1.1.0", day=10)[0], 201)

    def test_stale_precedes_state_errors(self):
        release("p", "1.0.0", day=30)
        err(self, release("p", "1.0.0", day=2), 409, "stale_time")  # not already_released
        # stage 4: a scan may be up to 14 days late; 28 days late is stale before unknown_release
        err(self, scan("d1", [("nope", "1.0.0")], day=2), 409, "stale_time")  # not unknown_release
        err(self, call("POST", "/advisories/none/exploited", FEED, {"day": 2}), 404, "not_found")

    def test_validation_precedes_stale(self):
        release("p", "1.0.0", day=10)
        err(self, call("POST", "/releases", FEED, {"package": "p", "version": "bad", "day": 2}),
            422, "validation_failed")

    def test_day_only_rises_on_success(self):
        release("p", "1.0.0", day=5)
        err(self, release("p", "1.0.0", day=50), 409, "already_released")
        err(self, call("POST", "/releases", FEED, {"package": "q", "version": "x", "day": 60}), 422, "validation_failed")
        self.assertEqual(release("q", "1.0.0", day=6)[0], 201)  # day 50/60 were not accepted
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 6)

    def test_plan_and_scan_and_change_days_stale(self):
        release("p", "1.0.0", day=30)   # stage 4: scans may be 14 days late, so make the gap larger
        err(self, scan("d1", [], day=3), 409, "stale_time")
        err(self, call("POST", "/deployments/d1/changes", OPS, {"day": 3, "criticality": 2}), 409, "stale_time")
        err(self, call("POST", "/plans", OPS, {"day": 3, "slots": 1}), 409, "stale_time")

    def test_clock_not_used(self):
        # a huge day is accepted and day is taken from the request
        self.assertEqual(release("p", "1.0.0", day=100000)[0], 201)
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 100000)


class TestReleases(Base):
    def test_create_shape(self):
        s, b = release("libz", "1.2.0", day=4)
        self.assertEqual(s, 201)
        self.assertEqual(b, {"release": {"package": "libz", "version": "1.2.0", "day": 4}})

    def test_duplicate(self):
        release("libz", "1.2.0")
        err(self, release("libz", "1.2.0", day=1), 409, "already_released")
        self.assertEqual(release("libz", "1.2.1", day=1)[0], 201)
        self.assertEqual(release("other", "1.2.0", day=1)[0], 201)

    def test_unknown_fields_and_missing(self):
        err(self, call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0, "x": 1}),
            422, "validation_failed")
        err(self, call("POST", "/releases", FEED, {"package": "p", "day": 0}), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, {"version": "1.0.0", "day": 0}), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, raw="[]"), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, raw="nope"), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, raw=""), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, {"package": 1, "version": "1.0.0", "day": 0}), 422, "validation_failed")


class TestAdvisories(Base):
    def test_create_shape(self):
        s, b = advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75, lik=120, day=3)
        self.assertEqual(s, 201)
        self.assertEqual(b, {"advisory": {"advisory_id": "A1", "package": "libz",
                                          "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                          "severity": 75, "likelihood": 120, "published_day": 3,
                                          "exploited_day": None}})
        s, b2 = call("GET", "/advisories/A1", OPS)
        self.assertEqual((s, b2), (200, b))

    def test_validation(self):
        bad_ranges = [[], [rng()] * 11, [rng("1.0.0", "1.0.0")], [rng("2.0.0", "1.0.0")],
                      [{"introduced": "1.0.0"}], [{"introduced": "1.0.0", "fixed": "x"}],
                      [{"introduced": "1.0.0", "fixed": None, "z": 1}], "no", [1],
                      [{"introduced": "01.0.0", "fixed": None}]]
        for r in bad_ranges:
            err(self, advisory("A1", "p", r), 422, "validation_failed")
        for sev in [-1, 101, 1.5, "5", None]:
            err(self, advisory("A1", "p", [rng()], sev=sev), 422, "validation_failed")
        for lik in [-1, 1001, 1.5, "5", None]:
            err(self, advisory("A1", "p", [rng()], lik=lik), 422, "validation_failed")
        err(self, advisory("A1", "Bad Pkg", [rng()]), 422, "validation_failed")
        err(self, call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "p", "ranges": [rng()],
                                                    "severity": 1, "likelihood": 1, "day": 0, "x": 1}),
            422, "validation_failed")

    def test_boundaries_valid(self):
        self.assertEqual(advisory("A1", "p", [rng()] * 10, sev=0, lik=0)[0], 201)
        self.assertEqual(advisory("A2", "p", [rng()], sev=100, lik=1000)[0], 201)
        self.assertEqual(advisory("A3", "p", [rng("1.0.0", None), rng(None, "0.5.0")])[0], 201)
        self.assertEqual(advisory("A4", "never-released", [rng("1.0.0", "1.0.1")])[0], 201)

    def test_duplicate(self):
        advisory("A1", "p", [rng()])
        err(self, advisory("A1", "q", [rng()]), 409, "already_exists")

    def test_get_unknown(self):
        err(self, call("GET", "/advisories/none", OPS), 404, "not_found")

    def test_exploited(self):
        advisory("A1", "p", [rng()], day=1)
        s, b = call("POST", "/advisories/A1/exploited", FEED, {"day": 9})
        self.assertEqual(s, 200)
        self.assertEqual(b["advisory"]["exploited_day"], 9)
        self.assertEqual(b["advisory"]["advisory_id"], "A1")
        err(self, call("POST", "/advisories/A1/exploited", FEED, {"day": 10}), 409, "already_exploited")
        self.assertEqual(call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 9)
        err(self, call("POST", "/advisories/none/exploited", FEED, {"day": 10}), 404, "not_found")
        err(self, call("POST", "/advisories/A1/exploited", FEED, {"day": 10, "x": 1}), 422, "validation_failed")
        err(self, call("POST", "/advisories/A1/exploited", FEED, {}), 422, "validation_failed")

    def test_exploited_validation_before_state(self):
        advisory("A1", "p", [rng()], day=1)
        call("POST", "/advisories/A1/exploited", FEED, {"day": 2})
        err(self, call("POST", "/advisories/A1/exploited", FEED, {"day": "x"}), 422, "validation_failed")


class TestScans(Base):
    def test_scan_replaces(self):
        release("a", "1.0.0"); release("b", "2.0.0")
        s, b = scan("d1", [("b", "2.0.0"), ("a", "1.0.0")], day=4)
        self.assertEqual(s, 200)
        self.assertEqual(b["deployment"], {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                           "windows": [0, 3],
                                           "packages": [{"package": "a", "version": "1.0.0"},
                                                        {"package": "b", "version": "2.0.0"}],
                                           "last_scan_day": 4})
        s, b = scan("d1", [("b", "2.0.0")], day=5)
        self.assertEqual(b["deployment"]["packages"], [{"package": "b", "version": "2.0.0"}])
        s, b = scan("d1", [], day=6)
        self.assertEqual(b["deployment"]["packages"], [])
        self.assertEqual(b["deployment"]["last_scan_day"], 6)
        self.assertEqual(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"], [])

    def test_get_before_scan(self):
        s, b = call("GET", "/deployments/d1", OPS)
        self.assertEqual(b["deployment"], {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                           "windows": [0, 3], "packages": [], "last_scan_day": None})

    def test_duplicate_package_422(self):
        release("a", "1.0.0"); release("a", "1.1.0")
        err(self, scan("d1", [("a", "1.0.0"), ("a", "1.1.0")]), 422, "validation_failed")
        err(self, scan("d1", [("a", "1.0.0"), ("a", "1.0.0")]), 422, "validation_failed")

    def test_unknown_release(self):
        release("a", "1.0.0")
        err(self, scan("d1", [("a", "1.0.1")]), 409, "unknown_release")
        err(self, scan("d1", [("zz", "1.0.0")]), 409, "unknown_release")
        # failed scan changes nothing
        scan("d1", [("a", "1.0.0")], day=1)
        err(self, scan("d1", [("a", "1.0.0"), ("zz", "1.0.0")], day=2), 409, "unknown_release")
        b = call("GET", "/deployments/d1", OPS)[1]["deployment"]
        self.assertEqual(b["packages"], [{"package": "a", "version": "1.0.0"}])
        self.assertEqual(b["last_scan_day"], 1)

    def test_validation(self):
        for body in [{"day": 0}, {"packages": []}, {"day": 0, "packages": {}}, {"day": 0, "packages": [1]},
                     {"day": 0, "packages": [{"package": "a"}]},
                     {"day": 0, "packages": [{"package": "a", "version": "x"}]},
                     {"day": 0, "packages": [], "x": 1},
                     {"day": 0, "packages": [{"package": "a", "version": "1.0.0", "x": 1}]}]:
            err(self, call("POST", "/deployments/d1/scans", SCAN, body), 422, "validation_failed")

    def test_validation_precedes_unknown_release(self):
        err(self, call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [
            {"package": "a", "version": "1.0.0"}, {"package": "a", "version": "1.0.0"}]}), 422, "validation_failed")


class TestChanges(Base):
    def test_change(self):
        s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 20, "criticality": 5, "windows": [1, 4]})
        self.assertEqual(s, 200)
        d = b["deployment"]
        self.assertEqual((d["criticality"], d["windows"], d["deployment_id"], d["team_id"]), (5, [1, 4], "d1", "t1"))
        s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 21, "criticality": 2})
        self.assertEqual(b["deployment"]["criticality"], 2)
        self.assertEqual(b["deployment"]["windows"], [1, 4])
        s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 22, "windows": [6]})
        self.assertEqual(b["deployment"]["criticality"], 2)
        self.assertEqual(b["deployment"]["windows"], [6])
        self.assertEqual(call("GET", "/deployments/d1", T1)[1]["deployment"]["windows"], [6])

    def test_validation(self):
        for body in [{"day": 1}, {"day": 1, "criticality": 0}, {"day": 1, "criticality": 6},
                     {"day": 1, "criticality": "2"}, {"day": 1, "windows": []}, {"day": 1, "windows": [7]},
                     {"day": 1, "windows": [1, 1]}, {"day": 1, "windows": "x"},
                     {"day": 1, "criticality": 2, "x": 1}, {"criticality": 2}]:
            err(self, call("POST", "/deployments/d1/changes", OPS, body), 422, "validation_failed")
        self.assertEqual(call("GET", "/deployments/d1", OPS)[1]["deployment"]["criticality"], 3)

    def test_change_does_not_move_fix_by_and_weights_use_new_values(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=80, day=0)
        scan("d1", [("p", "1.0.0")], day=1)
        e0 = exposures()[1]["exposures"][0]
        self.assertEqual(e0["fix_by"], 31)
        call("POST", "/deployments/d1/changes", OPS, {"day": 2, "criticality": 5})
        e1 = exposures()[1]["exposures"][0]
        self.assertEqual((e1["opened_day"], e1["fix_by"]), (1, 31))
        self.assertEqual(call("GET", "/summary", OPS)[1]["risk"], 5 * 80)


class TestExposures(Base):
    def setUp(self):
        super().setUp()
        release("p", "1.0.0"); release("p", "1.1.0"); release("p", "2.0.0")

    def test_opens_by_scan(self):
        advisory("A1", "p", [rng("1.0.0", "1.1.0")], sev=75, day=1)
        s, b = scan("d1", [("p", "1.0.0")], day=4)
        s, b = exposures()
        self.assertEqual(s, 200)
        self.assertEqual(b, {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "p",
                                            "version": "1.0.0", "opened_day": 4, "fix_by": 34,
                                            "exploited": False, "overdue": False}], "has_more": False})

    def test_opens_by_advisory_publication(self):
        scan("d1", [("p", "1.0.0")], day=2)
        self.assertEqual(exposures()[1]["exposures"], [])
        advisory("A1", "p", [rng(None, "2.0.0")], sev=95, day=6)
        e = exposures()[1]["exposures"]
        self.assertEqual(len(e), 1)
        self.assertEqual((e[0]["opened_day"], e[0]["fix_by"]), (6, 13))

    def test_advisory_for_unreleased_package_later_matches(self):
        advisory("A1", "later", [rng()], sev=10, day=1)
        release("later", "1.0.0", day=2)
        scan("d1", [("later", "1.0.0")], day=3)
        e = exposures()[1]["exposures"]
        self.assertEqual((e[0]["opened_day"], e[0]["fix_by"]), (3, 183))

    def test_fix_by_buckets(self):
        for sev, add in [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)]:
            reset()
            release("p", "1.0.0")
            advisory("A1", "p", [rng()], sev=sev, day=0)
            scan("d1", [("p", "1.0.0")], day=10)
            e = exposures()[1]["exposures"][0]
            self.assertEqual(e["fix_by"], 10 + add, "sev %d" % sev)

    def test_range_boundaries(self):
        advisory("A1", "p", [rng("1.0.0", "1.1.0")])
        scan("d1", [("p", "1.0.0")], day=1)   # introduced inclusive
        scan("d2", [("p", "1.1.0")], day=1)   # fixed exclusive
        self.assertEqual([e["deployment_id"] for e in exposures()[1]["exposures"]], ["d1"])

    def test_null_bounds(self):
        advisory("A1", "p", [rng(None, "1.1.0")])
        advisory("A2", "p", [rng("1.1.0", None)])
        scan("d1", [("p", "1.0.0")], day=1)
        scan("d2", [("p", "1.1.0")], day=1)
        scan("d3", [("p", "2.0.0")], day=1)
        got = [(e["deployment_id"], e["advisory_id"]) for e in exposures()[1]["exposures"]]
        self.assertEqual(got, [("d1", "A1"), ("d2", "A2"), ("d3", "A2")])

    def test_multiple_ranges_and_other_package(self):
        release("q", "1.0.0")
        advisory("A1", "p", [rng("1.0.0", "1.0.1"), rng("2.0.0", None)])
        scan("d1", [("p", "1.1.0"), ("q", "1.0.0")], day=1)
        scan("d2", [("p", "2.0.0")], day=1)
        self.assertEqual([e["deployment_id"] for e in exposures()[1]["exposures"]], ["d2"])

    def test_closes_on_scan_and_reopens_as_new(self):
        advisory("A1", "p", [rng(None, "1.1.0")], sev=75)
        scan("d1", [("p", "1.0.0")], day=3)
        scan("d1", [("p", "1.1.0")], day=5)
        self.assertEqual(exposures()[1]["exposures"], [])
        scan("d1", [("p", "1.0.0")], day=9)
        e = exposures()[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (9, 39))

    def test_rescan_same_keeps_opened_day(self):
        advisory("A1", "p", [rng()], sev=75)
        scan("d1", [("p", "1.0.0")], day=3)
        scan("d1", [("p", "1.0.0")], day=8)
        e = exposures()[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (3, 33))

    def test_version_change_within_range_updates_version(self):
        advisory("A1", "p", [rng()], sev=75)
        scan("d1", [("p", "1.0.0")], day=3)
        scan("d1", [("p", "1.1.0")], day=8)
        e = exposures()[1]["exposures"][0]
        self.assertEqual(e["version"], "1.1.0")

    def test_empty_scan_closes(self):
        advisory("A1", "p", [rng()])
        scan("d1", [("p", "1.0.0")], day=3)
        scan("d1", [], day=4)
        self.assertEqual(exposures()[1]["exposures"], [])

    def test_exploited_and_overdue(self):
        advisory("A1", "p", [rng()], sev=95, day=0)
        scan("d1", [("p", "1.0.0")], day=1)   # fix_by 8
        self.assertFalse(exposures()[1]["exposures"][0]["exploited"])
        call("POST", "/advisories/A1/exploited", FEED, {"day": 2})
        e = exposures()[1]["exposures"][0]
        self.assertTrue(e["exploited"])
        self.assertFalse(e["overdue"])
        release("p", "3.0.0", day=8)           # highest day == fix_by -> not overdue
        self.assertFalse(exposures()[1]["exposures"][0]["overdue"])
        release("p", "3.1.0", day=9)           # > fix_by -> overdue
        e = exposures()[1]["exposures"][0]
        self.assertTrue(e["overdue"])
        self.assertEqual(e["fix_by"], 8)

    def test_listing_order_and_pagination(self):
        cfg = json.loads(json.dumps(DEFAULT))
        cfg["deployments"] = [{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]}
                              for i in ["d2", "d10", "d1", "D9"]]
        reset(cfg)
        release("p", "1.0.0")
        for a in ["b", "a", "A10", "A2"]:
            advisory(a, "p", [rng()], sev=10)
        for d in ["d2", "d10", "d1", "D9"]:
            scan(d, [("p", "1.0.0")], day=1)
        s, b = exposures()
        keys = [(e["deployment_id"], e["advisory_id"]) for e in b["exposures"]]
        exp = sorted((d, a) for d in ["d2", "d10", "d1", "D9"] for a in ["b", "a", "A10", "A2"])
        self.assertEqual(keys, exp)
        self.assertFalse(b["has_more"])
        # limit / has_more / after
        s, b = exposures(q="?limit=5")
        self.assertEqual(len(b["exposures"]), 5)
        self.assertTrue(b["has_more"])
        last = b["exposures"][-1]
        s, b2 = exposures(q="?limit=5&after=%s/%s" % (last["deployment_id"], last["advisory_id"]))
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in b["exposures"] + b2["exposures"]][:10],
                         exp[:10])
        self.assertEqual(len(b2["exposures"]), 5)
        s, b3 = exposures(q="?limit=16")
        self.assertEqual((len(b3["exposures"]), b3["has_more"]), (16, False))
        s, b3 = exposures(q="?limit=15")
        self.assertEqual((len(b3["exposures"]), b3["has_more"]), (15, True))
        # after a key that does not exist
        s, b4 = exposures(q="?after=d1/zzz")
        self.assertEqual(s, 200)
        self.assertEqual(b4["exposures"][0]["deployment_id"], "d10")
        s, b5 = exposures(q="?after=d1/A10&limit=1")
        self.assertEqual((b5["exposures"][0]["deployment_id"], b5["exposures"][0]["advisory_id"]), ("d1", "A2"))
        # filter
        s, b6 = exposures(q="?deployment_id=d10")
        self.assertEqual({e["deployment_id"] for e in b6["exposures"]}, {"d10"})
        self.assertEqual(len(b6["exposures"]), 4)
        s, b7 = exposures(q="?deployment_id=d10&limit=2&after=d10/A2")
        self.assertEqual([e["advisory_id"] for e in b7["exposures"]], ["a", "b"])
        self.assertFalse(b7["has_more"])

    def test_query_validation(self):
        for q in ["?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=", "?limit=1.5",
                  "?after=a", "?after=a/b/c", "?after=/", "?after=a/", "?after=/b", "?after=a/b%20c", "?after="]:
            err(self, exposures(q=q), 422, "validation_failed")
        self.assertEqual(exposures(q="?limit=1")[0], 200)
        self.assertEqual(exposures(q="?limit=500")[0], 200)
        err(self, exposures(q="?deployment_id=zzz"), 404, "not_found")

    def test_team_scope(self):
        advisory("A1", "p", [rng()])
        scan("d1", [("p", "1.0.0")], day=1)
        scan("d3", [("p", "1.0.0")], day=1)
        self.assertEqual([e["deployment_id"] for e in exposures(T1)[1]["exposures"]], ["d1"])
        self.assertEqual([e["deployment_id"] for e in exposures(T2)[1]["exposures"]], ["d3"])
        self.assertEqual([e["deployment_id"] for e in exposures(OPS)[1]["exposures"]], ["d1", "d3"])
        err(self, exposures(T1, "?deployment_id=d3"), 404, "not_found")
        self.assertEqual(len(exposures(T1, "?deployment_id=d1")[1]["exposures"]), 1)


class TestSummary(Base):
    def test_empty(self):
        s, b = call("GET", "/summary", OPS)
        self.assertEqual(b, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_risk(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=95, day=0)   # fix_by = open+7
        advisory("A2", "p", [rng()], sev=50, day=0)   # fix_by = open+90
        scan("d1", [("p", "1.0.0")], day=1)           # crit 3: fix_by 8 / 91
        scan("d3", [("p", "1.0.0")], day=1)           # crit 5
        s, b = call("GET", "/summary", OPS)
        self.assertEqual(b, {"day": 1, "open_exposures": 4, "overdue": 0, "exploited_open": 0,
                             "risk": 3 * 95 + 3 * 50 + 5 * 95 + 5 * 50})
        call("POST", "/advisories/A2/exploited", FEED, {"day": 1})
        b = call("GET", "/summary", OPS)[1]
        self.assertEqual(b["exploited_open"], 2)
        self.assertEqual(b["risk"], 3 * 95 + 3 * 50 * 10 + 5 * 95 + 5 * 50 * 10)
        release("p", "9.0.0", day=9)    # day 9 > fix_by 8 -> A1 exposures overdue, weight x5
        b = call("GET", "/summary", OPS)[1]
        self.assertEqual((b["day"], b["overdue"], b["open_exposures"]), (9, 2, 4))
        self.assertEqual(b["risk"], 3 * 95 * 5 + 3 * 50 * 10 + 5 * 95 * 5 + 5 * 50 * 10)

    def test_exploited_day_in_future_not_counted(self):
        # exploited_day <= d required; exploited_day is never in the future of the highest day since
        # day can only be flagged at an accepted day, but multiplier applies from exploited_day.
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=10, day=0)
        scan("d2", [("p", "1.0.0")], day=1)
        call("POST", "/advisories/A1/exploited", FEED, {"day": 1})
        self.assertEqual(call("GET", "/summary", OPS)[1]["risk"], 1 * 10 * 10)

    def test_overdue_boundary_strict(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()], sev=95, day=0)
        scan("d1", [("p", "1.0.0")], day=1)   # fix_by 8
        release("p", "1.0.1", day=8)
        b = call("GET", "/summary", OPS)[1]
        self.assertEqual((b["overdue"], b["risk"]), (0, 3 * 95))
        release("p", "1.0.2", day=9)
        b = call("GET", "/summary", OPS)[1]
        self.assertEqual((b["overdue"], b["risk"]), (1, 3 * 95 * 5))


class TestPlans(Base):
    def setUp(self):
        super().setUp()
        for v in ["1.0.0", "1.1.0", "2.0.0"]:
            release("p", v)

    def plan(self, day, slots, **kw):
        return call("POST", "/plans", OPS, {"day": day, "slots": slots}, **kw)

    def test_shape_and_empty(self):
        s, b = self.plan(7, 12)
        self.assertEqual(s, 201)
        self.assertEqual(b, {"plan": {"day": 7, "slots": 12, "upgrades": []}})

    def test_validation(self):
        for body in [{"day": 1}, {"slots": 1}, {"day": 1, "slots": -1}, {"day": 1, "slots": 1001},
                     {"day": 1, "slots": 1.5}, {"day": 1, "slots": "1"}, {"day": 1, "slots": 1, "x": 1},
                     {"day": -1, "slots": 1}]:
            err(self, call("POST", "/plans", OPS, body), 422, "validation_failed")
        self.assertEqual(self.plan(1, 0)[1]["plan"]["upgrades"], [])
        self.assertEqual(self.plan(2, 1000)[0], 201)

    def test_one_plan_per_day(self):
        self.assertEqual(self.plan(7, 1)[0], 201)
        err(self, self.plan(7, 5), 409, "already_planned")
        self.assertEqual(self.plan(8, 5)[0], 201)

    def test_zero_slots(self):
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d3", [("p", "1.0.0")], day=1)
        self.assertEqual(self.plan(2, 0)[1]["plan"]["upgrades"], [])

    def check_rules(self, plan, day, slots, running, windows, released):
        """running: {dep: {pkg: ver}}; windows {dep: [..]}; released {pkg:[ver]}"""
        ups = plan["upgrades"]
        self.assertLessEqual(len(ups), slots)
        seen = set()
        vk = lambda v: tuple(int(x) for x in v.split("."))
        for u in ups:
            self.assertEqual(set(u), {"deployment_id", "package", "version"})
            k = (u["deployment_id"], u["package"])
            self.assertNotIn(k, seen)
            seen.add(k)
            self.assertIn(day % 7, windows[u["deployment_id"]])
            self.assertIn(u["package"], running[u["deployment_id"]])
            self.assertIn(u["version"], released[u["package"]])
            self.assertGreater(vk(u["version"]), vk(running[u["deployment_id"]][u["package"]]))

    def test_rules_window_and_closing(self):
        advisory("A1", "p", [rng(None, "2.0.0")], sev=60)
        scan("d1", [("p", "1.0.0")], day=1)   # windows 0,3
        scan("d2", [("p", "1.0.0")], day=1)   # windows 1
        scan("d3", [("p", "1.0.0")], day=1)   # all
        s, b = self.plan(7, 10)               # 7 % 7 == 0 -> d1, d3
        self.assertEqual(s, 201)
        self.check_rules(b["plan"], 7, 10, {d: {"p": "1.0.0"} for d in ["d1", "d2", "d3"]},
                         {"d1": [0, 3], "d2": [1], "d3": list(range(7))}, {"p": ["1.0.0", "1.1.0", "2.0.0"]})
        by = {u["deployment_id"]: u for u in b["plan"]["upgrades"]}
        self.assertEqual(set(by), {"d1", "d3"})          # rule 4: both exposures closable -> both upgraded
        for u in by.values():
            self.assertEqual(u["version"], "2.0.0")      # only 2.0.0 lies outside the range

    def test_rule4_fill_slots(self):
        advisory("A1", "p", [rng(None, "2.0.0")], sev=60)
        cfg = json.loads(json.dumps(DEFAULT))
        cfg["deployments"] = [{"deployment_id": "e%d" % i, "team_id": "t1", "criticality": 1, "windows": [0]}
                              for i in range(6)]
        reset(cfg)
        for v in ["1.0.0", "1.1.0", "2.0.0"]:
            release("p", v)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=60)
        for i in range(6):
            scan("e%d" % i, [("p", "1.0.0")], day=1)
        s, b = self.plan(7, 4)
        self.assertEqual(len(b["plan"]["upgrades"]), 4)
        self.assertEqual(len({u["deployment_id"] for u in b["plan"]["upgrades"]}), 4)
        s, b = self.plan(14, 100)
        self.assertEqual(len({u["deployment_id"] for u in b["plan"]["upgrades"] if u["version"] == "2.0.0"}), 6)

    def test_only_newer_released_versions(self):
        advisory("A1", "p", [rng()], sev=60)   # everything vulnerable, nothing closes
        scan("d3", [("p", "2.0.0")], day=1)
        s, b = self.plan(2, 5)
        self.assertEqual(b["plan"]["upgrades"], [])     # latest already: no newer version
        # a release newer than running appears, but it does not close; rule 3 still bounds it
        release("p", "3.0.0", day=2)
        b = self.plan(3, 5)[1]["plan"]
        for u in b["upgrades"]:
            self.assertEqual((u["deployment_id"], u["package"], u["version"]), ("d3", "p", "3.0.0"))

    def test_fix_released_after_scan_not_before(self):
        advisory("A1", "p", [rng(None, "3.0.0")], sev=60)
        scan("d3", [("p", "1.0.0")], day=1)
        b = self.plan(2, 5)[1]["plan"]
        for u in b["upgrades"]:
            self.assertIn(u["version"], ["1.1.0", "2.0.0"])   # 3.0.0 is not released yet
        release("p", "3.0.0", day=3)
        b = self.plan(4, 5)[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["version"]) for u in b["upgrades"]], [("d3", "3.0.0")])

    def test_plan_changes_nothing_running(self):
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d3", [("p", "1.0.0")], day=1)
        self.plan(2, 5)
        d = call("GET", "/deployments/d3", OPS)[1]["deployment"]
        self.assertEqual(d["packages"], [{"package": "p", "version": "1.0.0"}])
        self.assertEqual(len(exposures()[1]["exposures"]), 1)

    def test_change_windows_apply_to_plans(self):
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d2", [("p", "1.0.0")], day=1)
        self.assertEqual(self.plan(7, 5)[1]["plan"]["upgrades"], [])        # day%7==0, windows [1]
        call("POST", "/deployments/d2/changes", OPS, {"day": 8, "windows": [0, 2]})
        b = self.plan(14, 5)[1]["plan"]
        self.assertEqual([u["deployment_id"] for u in b["upgrades"]], ["d2"])

    def test_multiple_packages_one_per_dep_package(self):
        release("q", "1.0.0"); release("q", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")])
        advisory("A2", "p", [rng(None, "1.1.0")])
        advisory("A3", "q", [rng(None, "2.0.0")])
        scan("d3", [("p", "1.0.0"), ("q", "1.0.0")], day=1)
        b = self.plan(2, 10)[1]["plan"]
        keys = [(u["deployment_id"], u["package"]) for u in b["upgrades"]]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(set(keys), {("d3", "p"), ("d3", "q")})
        p = [u for u in b["upgrades"] if u["package"] == "p"][0]
        self.assertEqual(p["version"], "2.0.0")    # must close both A1 and A2

    def test_slots_limit_with_many_closable(self):
        advisory("A1", "p", [rng(None, "2.0.0")])
        for d in ["d1", "d2", "d3"]:
            scan(d, [("p", "1.0.0")], day=1)
        b = self.plan(6 + 7, 2)[1]["plan"]   # day 13 -> 6 : only none? d3 only
        self.assertLessEqual(len(b["upgrades"]), 2)

    def test_idempotent_plan_replay(self):
        advisory("A1", "p", [rng(None, "2.0.0")])
        scan("d3", [("p", "1.0.0")], day=1)
        s1, b1 = self.plan(2, 5, key="plan-key-1")
        s2, b2 = self.plan(2, 5, key="plan-key-1")
        self.assertEqual((s1, b1), (s2, b2))
        self.assertEqual(s1, 201)

    def test_plan_stale_and_day_rises(self):
        self.assertEqual(self.plan(20, 1)[0], 201)
        err(self, self.plan(19, 1), 409, "stale_time")
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 20)
        err(self, self.plan(20, 1), 409, "already_planned")


class TestPolicyQuality(Base):
    """Spec 14 is a starting policy, not a requirement; failures here are informational."""

    def test_highest_weight_first(self):
        for v in ["1.0.0", "2.0.0"]:
            release("p", v)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=10)
        advisory("A2", "p", [rng(None, "2.0.0")], sev=95)
        scan("d3", [("p", "1.0.0")], day=1)   # crit 5, 1 package
        release("q", "1.0.0"); release("q", "2.0.0")
        advisory("A3", "q", [rng(None, "2.0.0")], sev=20)
        scan("d1", [("q", "1.0.0")], day=1)
        s, b = call("POST", "/plans", OPS, {"day": 7, "slots": 1})
        self.assertEqual([(u["deployment_id"], u["package"]) for u in b["plan"]["upgrades"]], [("d3", "p")])

    def test_exploited_weighs_more(self):
        for v in ["1.0.0", "2.0.0"]:
            release("p", v); release("q", v)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        advisory("A2", "q", [rng(None, "2.0.0")], sev=50)
        scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], day=1)
        call("POST", "/advisories/A2/exploited", FEED, {"day": 1})
        b = call("POST", "/plans", OPS, {"day": 7, "slots": 1})[1]
        self.assertEqual([(u["deployment_id"], u["package"]) for u in b["plan"]["upgrades"]], [("d1", "q")])

    def test_tie_break_deployment_id(self):
        cfg = json.loads(json.dumps(DEFAULT))
        cfg["deployments"] = [{"deployment_id": i, "team_id": "t1", "criticality": 2, "windows": [0]}
                              for i in ["b", "a", "c"]]
        reset(cfg)
        release("p", "1.0.0"); release("p", "2.0.0")
        advisory("A1", "p", [rng(None, "2.0.0")], sev=50)
        for d in "bac":
            scan(d, [("p", "1.0.0")], day=1)
        b = call("POST", "/plans", OPS, {"day": 7, "slots": 2})[1]
        self.assertEqual(sorted(u["deployment_id"] for u in b["plan"]["upgrades"]), ["a", "b"])


class TestIdempotency(Base):
    def test_key_required_and_valid(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        err(self, call("POST", "/releases", FEED, body, key=None), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, body, key=""), 422, "validation_failed")
        err(self, call("POST", "/releases", FEED, body, key="x" * 201), 422, "validation_failed")
        self.assertEqual(call("POST", "/releases", FEED, body, key="x" * 200)[0], 201)

    def test_key_required_on_all_mutations(self):
        advisory("A1", "p", [rng()])
        for path, tok, body in [("/advisories", FEED, {"advisory_id": "B", "package": "p", "ranges": [rng()],
                                                        "severity": 1, "likelihood": 1, "day": 0}),
                                ("/advisories/A1/exploited", FEED, {"day": 0}),
                                ("/deployments/d1/scans", SCAN, {"day": 0, "packages": []}),
                                ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2}),
                                ("/plans", OPS, {"day": 1, "slots": 1}),
                                ("/tokens", OPS, {"team_id": "t1", "token": "nn", "day": 0})]:
            err(self, call("POST", path, tok, body, key=None), 422, "validation_failed")

    def test_replay_release(self):
        body = {"package": "p", "version": "1.0.0", "day": 3}
        r1 = call("POST", "/releases", FEED, body, key="K1")
        r2 = call("POST", "/releases", FEED, body, key="K1")
        self.assertEqual(r1[0], 201)
        self.assertEqual(r1, r2)

    def test_replay_refusal(self):
        release("p", "1.0.0", day=3)
        body = {"package": "p", "version": "1.0.0", "day": 3}
        r1 = call("POST", "/releases", FEED, body, key="K1")
        r2 = call("POST", "/releases", FEED, body, key="K1")
        err(self, r1, 409, "already_released")
        self.assertEqual(r1, r2)

    def test_reuse_different_body_or_path(self):
        call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key="K1")
        err(self, call("POST", "/releases", FEED, {"package": "p", "version": "1.0.1", "day": 0}, key="K1"),
            409, "idempotency_key_reuse")
        err(self, call("POST", "/advisories", FEED, {"advisory_id": "A", "package": "p", "ranges": [rng()],
                                                    "severity": 1, "likelihood": 1, "day": 0}, key="K1"),
            409, "idempotency_key_reuse")
        # the different release was not created
        self.assertEqual(release("p", "1.0.1")[0], 201)

    def test_replay_scan_and_change_do_nothing_twice(self):
        release("p", "1.0.0")
        body = {"day": 2, "packages": [{"package": "p", "version": "1.0.0"}]}
        r1 = call("POST", "/deployments/d1/scans", SCAN, body, key="S1")
        scan("d1", [], day=3)
        r2 = call("POST", "/deployments/d1/scans", SCAN, body, key="S1")   # earlier day, still replayed
        self.assertEqual(r1, r2)
        # replay must not have re-applied the scan
        self.assertEqual(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"], [])
        cb = {"day": 3, "criticality": 4}
        c1 = call("POST", "/deployments/d1/changes", OPS, cb, key="C1")
        call("POST", "/deployments/d1/changes", OPS, {"day": 3, "criticality": 2}, key="C2")
        c2 = call("POST", "/deployments/d1/changes", OPS, cb, key="C1")
        self.assertEqual(c1, c2)
        self.assertEqual(call("GET", "/deployments/d1", OPS)[1]["deployment"]["criticality"], 2)

    def test_replay_before_stale_time(self):
        body = {"package": "p", "version": "1.0.0", "day": 3}
        r1 = call("POST", "/releases", FEED, body, key="K1")
        release("q", "1.0.0", day=50)
        r2 = call("POST", "/releases", FEED, body, key="K1")
        self.assertEqual(r1, r2)
        self.assertEqual(r2[0], 201)

    def test_replay_stale_refusal_returns_same(self):
        release("q", "1.0.0", day=50)
        body = {"package": "p", "version": "1.0.0", "day": 3}
        r1 = call("POST", "/releases", FEED, body, key="K1")
        err(self, r1, 409, "stale_time")
        self.assertEqual(call("POST", "/releases", FEED, body, key="K1"), r1)

    def test_replay_advisory_and_exploited(self):
        body = {"advisory_id": "A1", "package": "p", "ranges": [rng()], "severity": 5, "likelihood": 5, "day": 1}
        a1 = call("POST", "/advisories", FEED, body, key="A")
        self.assertEqual(call("POST", "/advisories", FEED, body, key="A"), a1)
        e1 = call("POST", "/advisories/A1/exploited", FEED, {"day": 2}, key="E")
        self.assertEqual(e1[0], 200)
        self.assertEqual(call("POST", "/advisories/A1/exploited", FEED, {"day": 2}, key="E"), e1)

    def test_keys_scoped_per_caller(self):
        # same key by two different callers is two different keys
        self.assertEqual(call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key="same")[0], 201)
        self.assertEqual(call("POST", "/plans", OPS, {"day": 1, "slots": 1}, key="same")[0], 201)
        self.assertEqual(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": []}, key="same")[0], 200)

    def test_body_checked_before_key_reuse(self):
        call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key="K1")
        err(self, call("POST", "/releases", FEED, {"package": "p", "version": "bad", "day": 0}, key="K1"),
            422, "validation_failed")

    def test_concurrent_same_key(self):
        import threading
        out = []
        body = {"package": "p", "version": "1.0.0", "day": 0}

        def go():
            out.append(call("POST", "/releases", FEED, body, key="CC"))
        ts = [threading.Thread(target=go) for _ in range(10)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(out), 10)
        self.assertTrue(all(o == out[0] for o in out), out)
        self.assertEqual(out[0][0], 201)

    def test_concurrent_distinct_duplicates(self):
        import threading
        out = []

        def go(i):
            out.append(call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0},
                            key="X%d" % i)[0])
        ts = [threading.Thread(target=go, args=(i,)) for i in range(20)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(sorted(out), [201] + [409] * 19)


class TestTokens(Base):
    def test_rotate_team_token(self):
        s, b = call("POST", "/tokens", OPS, {"team_id": "t1", "token": "new-t1", "day": 12})
        self.assertEqual((s, b), (200, {"token": {"team_id": "t1", "day": 12}}))
        err(self, call("GET", "/deployments/d1", T1), 401, "unauthenticated")
        self.assertEqual(call("GET", "/deployments/d1", "new-t1")[0], 200)
        err(self, call("GET", "/deployments/d3", "new-t1"), 404, "not_found")

    def test_token_taken(self):
        for t in (T1, T2, FEED, SCAN, OPS):
            err(self, call("POST", "/tokens", OPS, {"team_id": "t1", "token": t, "day": 1}), 409, "token_taken")
        call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 1})
        err(self, call("POST", "/tokens", OPS, {"team_id": "t2", "token": "n1", "day": 1}), 409, "token_taken")
        # a token that was held in the past is still taken
        err(self, call("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": 1}), 409, "token_taken")

    def test_unknown_team_and_validation(self):
        err(self, call("POST", "/tokens", OPS, {"team_id": "zz", "token": "n", "day": 1}), 404, "not_found")
        for body in [{"token": "n", "day": 1}, {"team_id": "t1", "day": 1}, {"team_id": "t1", "token": "n"},
                     {"team_id": "t1", "token": "", "day": 1}, {"team_id": "t1", "token": 5, "day": 1},
                     {"team_id": "t1", "token": "n", "day": -1}, {"team_id": "t1", "token": "n", "day": 1, "zz": 1}]:
            err(self, call("POST", "/tokens", OPS, body), 422, "validation_failed")

    def test_token_day_stale(self):
        release("p", "1.0.0", day=10)
        err(self, call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n", "day": 2}), 409, "stale_time")
        self.assertEqual(call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n", "day": 10})[0], 200)

    def test_feed_and_scanner_rotation_shapes(self):
        # lead decision: {"role":"feed"|"scanner"}, {"feed":true}, {"scanner":true}; team_id optional
        # (known team else 404, ignored); answer {"token":{"team_id":null,"day":N}}
        n = 0
        for who, old in [("feed", FEED), ("scanner", SCAN)]:
            for shape in (lambda t: {"role": who, "token": t, "day": 1},
                          lambda t: {who: True, "token": t, "day": 1},
                          lambda t: {who: True, "team_id": "t1", "token": t, "day": 1}):
                n += 1
                new = "rot-%s-%d" % (who, n)
                s, b = call("POST", "/tokens", OPS, shape(new))
                self.assertEqual((s, b), (200, {"token": {"team_id": None, "day": 1}}))
                probe = ("/releases", {"package": "p%d" % n, "version": "1.0.0", "day": 1}) if who == "feed" \
                    else ("/deployments/d1/scans", {"day": 1, "packages": []})
                err(self, call("POST", probe[0], old, probe[1]), 401, "unauthenticated")
                self.assertIn(call("POST", probe[0], new, probe[1])[0], (200, 201))
                old = new
        # team tokens unaffected
        self.assertEqual(call("GET", "/deployments/d1", T1)[0], 200)

    def test_feed_rotation_errors(self):
        err(self, call("POST", "/tokens", OPS, {"feed": True, "team_id": "zz", "token": "q1", "day": 1}), 404, "not_found")
        err(self, call("POST", "/tokens", OPS, {"feed": True, "scanner": True, "token": "q2", "day": 1}), 422, "validation_failed")
        err(self, call("POST", "/tokens", OPS, {"role": "feed", "scanner": True, "token": "q3", "day": 1}), 422, "validation_failed")
        err(self, call("POST", "/tokens", OPS, {"role": "bogus", "token": "q4", "day": 1}), 422, "validation_failed")
        err(self, call("POST", "/tokens", OPS, {"role": "feed", "token": "q5", "day": 1, "zz": 1}), 422, "validation_failed")
        err(self, call("POST", "/tokens", OPS, {"role": "feed", "token": T1, "day": 1}), 409, "token_taken")
        self.assertEqual(call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 1})[0], 201)

    def test_team_form_accepts_optional_role_team(self):
        s, b = call("POST", "/tokens", OPS, {"team_id": "t1", "role": "team", "token": "rt1", "day": 1})
        self.assertEqual((s, b), (200, {"token": {"team_id": "t1", "day": 1}}))

    def test_idempotency_key_survives_token_change(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        r1 = call("POST", "/releases", FEED, body, key="KEEP")
        call("POST", "/tokens", OPS, {"feed": True, "token": "nf", "day": 0})
        s, _ = call("GET", "/summary", OPS)
        # whichever shape worked, rotate feed if still old token
        if call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 0})[0] == 401:
            r2 = call("POST", "/releases", "nf", body, key="KEEP")
            self.assertEqual(r1, r2)
        else:
            self.skipTest("feed rotation shape not accepted")


class TestExportImport(Base):
    def build(self):
        for v in ["1.0.0", "1.1.0", "2.0.0"]:
            release("p", v)
        advisory("A1", "p", [rng(None, "2.0.0")], sev=75, day=1)
        scan("d1", [("p", "1.0.0")], day=2)
        scan("d3", [("p", "1.1.0")], day=2)
        call("POST", "/advisories/A1/exploited", FEED, {"day": 3})
        call("POST", "/deployments/d2/changes", OPS, {"day": 4, "criticality": 4, "windows": [2]})
        call("POST", "/tokens", OPS, {"team_id": "t1", "token": "rot-t1", "day": 4})
        call("POST", "/plans", OPS, {"day": 7, "slots": 1}, key="PK")
        call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 8}, key="RK")

    def snapshot(self, tok="rot-t1"):
        return {
            "summary": call("GET", "/summary", OPS),
            "exposures": call("GET", "/exposures", OPS),
            "d1": call("GET", "/deployments/d1", OPS),
            "d2": call("GET", "/deployments/d2", OPS),
            "adv": call("GET", "/advisories/A1", OPS),
            "team": call("GET", "/deployments/d1", tok),
        }

    def test_roundtrip(self):
        self.build()
        before = self.snapshot()
        s, doc = call("GET", "/_test/export", key=None)
        self.assertEqual(s, 200)
        self.assertIsInstance(doc, (dict, list))
        reset()
        self.assertEqual(exposures()[1]["exposures"], [])
        s, r = call("POST", "/_test/import", body=doc, key=None, timeout=10)
        self.assertEqual(s, 204, r)
        self.assertEqual(self.snapshot(), before)
        # replays still work after import
        r = call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 8}, key="RK")
        self.assertEqual(r[0], 201)
        self.assertEqual(call("POST", "/plans", OPS, {"day": 7, "slots": 1}, key="PK")[0], 201)
        err(self, release("p", "1.0.0", day=9), 409, "already_released")
        err(self, release("q", "1.0.0", day=3), 409, "stale_time")
        err(self, call("POST", "/tokens", OPS, {"team_id": "t1", "token": T1, "day": 9}), 409, "token_taken")
        err(self, call("GET", "/deployments/d1", T1), 401, "unauthenticated")

    def test_import_invalid_changes_nothing(self):
        self.build()
        before = self.snapshot()
        for raw in ["{}", "[]", "nope", '{"teams": 1}', '"x"', "null", '{"x": {"y": 1}}']:
            s, r = call("POST", "/_test/import", raw=raw, key=None, timeout=10)
            self.assertEqual(s, 422, raw)
            self.assertEqual(r["error"]["code"], "validation_failed")
        self.assertEqual(self.snapshot(), before)

    def test_import_replaces_state(self):
        self.build()
        s, doc = call("GET", "/_test/export", key=None)
        release("extra", "1.0.0", day=20)
        advisory("A9", "extra", [rng()], day=20)
        call("POST", "/_test/import", body=doc, key=None, timeout=10)
        self.assertEqual(call("GET", "/advisories/A9", OPS)[0], 404)
        self.assertEqual(release("extra", "1.0.0", day=20)[0], 201)

    def test_export_of_fresh_state(self):
        s, doc = call("GET", "/_test/export", key=None)
        self.assertEqual(s, 200)
        release("p", "1.0.0", day=5)
        self.assertEqual(call("POST", "/_test/import", body=doc, key=None, timeout=10)[0], 204)
        self.assertEqual(call("GET", "/summary", OPS)[1]["day"], 0)
        self.assertEqual(release("p", "1.0.0", day=0)[0], 201)

    def test_behaves_same_after_import(self):
        self.build()
        s, doc = call("GET", "/_test/export", key=None)
        # continue on original
        r1 = call("POST", "/plans", OPS, {"day": 14, "slots": 5}, key="N1")
        r1b = call("GET", "/summary", OPS)
        reset()
        call("POST", "/_test/import", body=doc, key=None, timeout=10)
        r2 = call("POST", "/plans", OPS, {"day": 14, "slots": 5}, key="N1")
        r2b = call("GET", "/summary", OPS)
        self.assertEqual((r1, r1b), (r2, r2b))


class TestMisc(Base):
    def test_error_envelope_for_unknown_route_not_required_but_json(self):
        s, b = call("GET", "/nope", OPS)
        self.assertIn(s, (404, 405))

    def test_concurrent_scans_consistent(self):
        import threading
        release("p", "1.0.0"); release("p", "1.1.0")
        advisory("A1", "p", [rng(None, "1.1.0")], sev=50)
        res = []

        def go(v, day):
            res.append(scan("d1", [("p", v)], day=day)[0])
        ts = [threading.Thread(target=go, args=("1.0.0" if i % 2 else "1.1.0", 1)) for i in range(20)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertTrue(all(r == 200 for r in res), res)
        d = call("GET", "/deployments/d1", OPS)[1]["deployment"]
        ex = exposures()[1]["exposures"]
        if d["packages"][0]["version"] == "1.0.0":
            self.assertEqual(len(ex), 1)
        else:
            self.assertEqual(ex, [])

    def test_large_volume(self):
        cfg = json.loads(json.dumps(DEFAULT))
        cfg["deployments"] = [{"deployment_id": "x%03d" % i, "team_id": "t1", "criticality": 1 + i % 5,
                               "windows": [i % 7]} for i in range(300)]
        reset(cfg)
        for i in range(30):
            release("pk%d" % i, "1.0.0"); release("pk%d" % i, "2.0.0")
        for i in range(30):
            advisory("A%d" % i, "pk%d" % i, [rng(None, "2.0.0")], sev=i * 3)
        for i in range(300):
            s, _ = scan("x%03d" % i, [("pk%d" % j, "1.0.0") for j in range(30)], day=1)
            self.assertEqual(s, 200)
        s, b = exposures(q="?limit=500")
        self.assertEqual((s, len(b["exposures"]), b["has_more"]), (200, 500, True))
        b = call("GET", "/summary", OPS)[1]
        self.assertEqual(b["open_exposures"], 9000)
        s, p = call("POST", "/plans", OPS, {"day": 7, "slots": 1000})
        self.assertEqual(s, 201)
        self.assertLessEqual(len(p["plan"]["upgrades"]), 1000)


class TestUnhashableInputs(Base):
    """Lists/objects/None/bool where ids, names, versions, windows, tokens belong must be
    422 validation_failed (never 5xx, never a dropped connection)."""
    BAD = [[1], {"a": 1}, [], {}, None, True, 1.5, [[1]], ["a"], [{"a": 1}]]

    def v422(self, resp):
        self.assertEqual(resp[0], 422, resp)
        self.assertEqual(resp[1]["error"]["code"], "validation_failed")

    def test_reset(self):
        for bad in self.BAD:
            for path in (("teams", 0, "team_id"), ("teams", 0, "token"), ("deployments", 0, "deployment_id"),
                         ("deployments", 0, "team_id"), ("deployments", 0, "criticality"),
                         ("deployments", 0, "windows"), ("feed_token",), ("scanner_token",), ("ops_token",)):
                c = json.loads(json.dumps(DEFAULT))
                o = c
                for k in path[:-1]:
                    o = o[k]
                o[path[-1]] = bad
                if path[-1] == "windows" and bad == [1]:
                    continue  # a valid window list
                s, r = call("POST", "/_test/reset", body=c, key=None, timeout=10)
                self.assertEqual(s, 422, (path, bad, s, r))
        for w in ([[1]], [{"a": 1}], [None], [True], [1.5], ["1"], [0, [1]]):
            c = json.loads(json.dumps(DEFAULT)); c["deployments"][0]["windows"] = w
            self.assertEqual(call("POST", "/_test/reset", body=c, key=None, timeout=10)[0], 422, w)
        for raw in ('[]', '"x"', '1', 'null', '{"teams": [[]], "deployments": [], "feed_token": "a", '
                    '"scanner_token": "b", "ops_token": "c"}',
                    '{"teams": [], "deployments": [[]], "feed_token": "a", "scanner_token": "b", "ops_token": "c"}'):
            self.assertEqual(call("POST", "/_test/reset", raw=raw, key=None, timeout=10)[0], 422, raw)
        self.assertEqual(call("GET", "/health", key=None)[0], 200)

    def test_releases_advisories(self):
        for bad in self.BAD:
            for k in ("package", "version", "day"):
                b = {"package": "p", "version": "1.0.0", "day": 0}; b[k] = bad
                self.v422(call("POST", "/releases", FEED, b))
            for k in ("advisory_id", "package", "ranges", "severity", "likelihood", "day"):
                b = {"advisory_id": "A", "package": "p", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0}
                b[k] = bad
                self.v422(call("POST", "/advisories", FEED, b))
            for k in ("introduced", "fixed"):
                r = rng(); r[k] = bad
                if bad is None:
                    continue
                self.v422(advisory("A", "p", [r]))

    def test_exploited_scans_changes_plans_tokens(self):
        release("p", "1.0.0")
        advisory("A1", "p", [rng()])
        for bad in self.BAD:
            self.v422(call("POST", "/advisories/A1/exploited", FEED, {"day": bad}))
            for k in ("day", "packages"):
                b = {"day": 1, "packages": []}; b[k] = bad
                if k == "packages" and bad == []:
                    continue  # valid empty scan
                self.v422(call("POST", "/deployments/d1/scans", SCAN, b))
            for k in ("package", "version"):
                e = {"package": "p", "version": "1.0.0"}; e[k] = bad
                self.v422(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [e]}))
            self.v422(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [bad]}))
            for k in ("day", "criticality", "windows"):
                b = {"day": 1, "criticality": 2, "windows": [1]}; b[k] = bad
                if k == "windows" and bad == [1]:
                    continue
                self.v422(call("POST", "/deployments/d1/changes", OPS, b))
            for k in ("day", "slots"):
                b = {"day": 1, "slots": 1}; b[k] = bad
                self.v422(call("POST", "/plans", OPS, b))
            for k in ("team_id", "token", "day"):
                b = {"team_id": "t1", "token": "nt", "day": 1}; b[k] = bad
                self.v422(call("POST", "/tokens", OPS, b))
            for k in ("role", "feed", "scanner"):
                if bad is True and k != "role":
                    continue
                b = {"token": "nt", "day": 1}; b[k] = bad
                s, r = call("POST", "/tokens", OPS, b)
                self.assertEqual(s, 422, (k, bad, s, r))
        for w in ([[1]], [{"a": 1}], [None], [True], ["1"], [1.5], [1, [2]]):
            self.v422(call("POST", "/deployments/d1/changes", OPS, {"day": 1, "windows": w}))
        # still alive and consistent
        self.assertEqual(call("GET", "/deployments/d1", OPS)[0], 200)

    def test_import_and_query_garbage(self):
        for raw in ('[[]]', '{"a": [[]]}', '{"teams": [[1]]}', '1', '{"teams": {}, "deployments": {}}'):
            s, r = call("POST", "/_test/import", raw=raw, key=None, timeout=10)
            self.assertEqual(s, 422, raw)
        for q in ("?deployment_id=%5B1%5D", "?deployment_id=%7B%7D"):
            self.assertIn(exposures(q=q)[0], (404, 422))
        for q in ("?limit=%5B1%5D", "?limit=%7B%7D", "?after=%5B1%5D/x"):
            self.assertEqual(exposures(q=q)[0], 422)
        self.assertEqual(call("GET", "/health", key=None)[0], 200)

    def test_idempotency_key_garbage_and_odd_bodies(self):
        for raw in ('[[1]]', '{"package": [1]}', '"s"', '123', 'true', '{"a":'):
            s, r = call("POST", "/releases", FEED, raw=raw)
            self.assertEqual(s, 422, raw)
        for key in ("a" * 201, ""):
            s, r = call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key=key)
            self.assertIn(s, (422,), key)


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--url" in args:
        i = args.index("--url")
        BASE = args[i + 1].rstrip("/")
        del args[i:i + 2]
    unittest.main(argv=[sys.argv[0]] + args, verbosity=2)
