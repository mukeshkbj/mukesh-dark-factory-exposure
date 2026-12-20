"""Exposure service (stage 4): stdlib-only HTTP API with an fsync'd append-only log."""
import bisect
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

import versions
from versions import ECOS

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
LOG_PATH = os.path.join(DATA_DIR, "state.log")
FORMAT = "exposure-export-4"
FORMAT_V1 = "exposure-export-1"
FORMAT_V2 = "exposure-export-2"
FORMAT_V3 = "exposure-export-3"
import time

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class ApiError(Exception):
    def __init__(self, status, code, message=""):
        self.status, self.code, self.message = status, code, message or code


def bad(msg="invalid request"):
    return ApiError(422, "validation_failed", msg)


# ---------- validators ----------
def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def v_day(v):
    if not is_int(v) or v < 0:
        raise bad("day")
    return v


def v_id(v):
    if not isinstance(v, str) or not ID_RE.fullmatch(v):
        raise bad("id")
    return v


def v_name(v):
    if not isinstance(v, str) or not NAME_RE.fullmatch(v):
        raise bad("package")
    return v


def v_eco(b):
    e = b.get("ecosystem", "plain")
    if not isinstance(e, str) or e not in ECOS:
        raise bad("ecosystem")
    return e


def v_ver(eco, v):
    r = versions.parse(eco, v)
    if r is None:
        raise bad("version")
    return r


def v_int(v, lo, hi, what):
    if not is_int(v) or v < lo or v > hi:
        raise bad(what)
    return v


def v_windows(v):
    if not isinstance(v, list) or not v:
        raise bad("windows")
    for w in v:
        v_int(w, 0, 6, "windows")
    if len(set(v)) != len(v):
        raise bad("windows")
    return list(v)


def v_obj(b, required, optional=()):
    if not isinstance(b, dict):
        raise bad("body must be an object")
    for k in b:
        if k not in required and k not in optional:
            raise bad("unknown field " + str(k))
    for k in required:
        if k not in b:
            raise bad("missing " + k)
    return b


def val_reset(b):
    v_obj(b, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    toks = []
    for k in ("feed_token", "scanner_token", "ops_token"):
        if not isinstance(b[k], str) or not b[k]:
            raise bad(k)
        toks.append(b[k])
    if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
        raise bad("lists")
    teams = set()
    for t in b["teams"]:
        v_obj(t, ["team_id", "token"])
        v_id(t["team_id"])
        if not isinstance(t["token"], str) or not t["token"]:
            raise bad("token")
        if t["team_id"] in teams:
            raise bad("dup team")
        teams.add(t["team_id"])
        toks.append(t["token"])
    if len(set(toks)) != len(toks):
        raise bad("tokens not unique")
    deps = set()
    for d in b["deployments"]:
        v_obj(d, ["deployment_id", "team_id", "criticality", "windows"])
        v_id(d["deployment_id"])
        if d["deployment_id"] in deps:
            raise bad("dup deployment")
        deps.add(d["deployment_id"])
        if not isinstance(d["team_id"], str) or d["team_id"] not in teams:
            raise bad("team_id")
        v_int(d["criticality"], 1, 5, "criticality")
        v_windows(d["windows"])
    return b


def val_release(b, p, st=None):
    v_obj(b, ["package", "version", "day"], ["ecosystem", "requires"])
    e = v_eco(b)
    v_name(b["package"]); v_ver(e, b["version"]); v_day(b["day"])
    if "requires" in b:
        r = b["requires"]
        if not isinstance(r, list) or len(r) > 10:
            raise bad("requires")
        seen = set()
        for x in r:
            v_obj(x, ["package", "range"])
            v_name(x["package"])
            if x["package"] == b["package"] or x["package"] in seen:
                raise bad("requires package")
            seen.add(x["package"])
            v_range(e, x["range"])


def v_range(e, x):
    v_obj(x, ["introduced", "fixed"])
    lo = hi = None
    if x["introduced"] is not None:
        lo = v_ver(e, x["introduced"])
    if x["fixed"] is not None:
        hi = v_ver(e, x["fixed"])
    if lo is not None and hi is not None and not lo < hi:
        raise bad("range order")


def val_yank(b, p, st=None):
    v_obj(b, ["package", "version", "day"], ["ecosystem"])
    e = v_eco(b)
    v_name(b["package"]); v_ver(e, b["version"]); v_day(b["day"])


def val_advisory(b, p, st=None):
    v_obj(b, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"],
          ["ecosystem"])
    e = v_eco(b)
    v_id(b["advisory_id"]); v_name(b["package"]); v_day(b["day"])
    v_int(b["severity"], 0, 100, "severity")
    v_int(b["likelihood"], 0, 1000, "likelihood")
    r = b["ranges"]
    if not isinstance(r, list) or not 1 <= len(r) <= 10:
        raise bad("ranges")
    for x in r:
        v_range(e, x)


def val_exploit(b, p, st=None):
    v_obj(b, ["day"], ["since"]); v_day(b["day"])
    if "since" in b:
        v_int(b["since"], 0, b["day"], "since")


def val_amend(b, p, st=None):
    v_obj(b, ["day"], ["ranges", "severity"]); v_day(b["day"])
    if "ranges" not in b and "severity" not in b:
        raise bad("nothing to amend")
    if "severity" in b:
        v_int(b["severity"], 0, 100, "severity")
    if "ranges" in b:
        e = st.advs[p["advisory_id"]]["ecosystem"]
        r = b["ranges"]
        if not isinstance(r, list) or not 1 <= len(r) <= 10:
            raise bad("ranges")
        for x in r:
            v_range(e, x)


def val_accept(b, p, st=None):
    v_obj(b, ["deployment_id", "advisory_id", "until", "day"])
    v_id(b["deployment_id"]); v_id(b["advisory_id"]); v_day(b["day"]); v_day(b["until"])
    if b["until"] < b["day"]:
        raise bad("until")


def val_day_only(b, p, st=None):
    v_obj(b, ["day"]); v_day(b["day"])


def val_scan(b, p, st=None):
    v_obj(b, ["day", "packages"]); v_day(b["day"])
    if not isinstance(b["packages"], list):
        raise bad("packages")
    seen = set()
    for x in b["packages"]:
        v_obj(x, ["package", "version"], ["ecosystem"])
        e = v_eco(x)
        v_name(x["package"]); v_ver(e, x["version"])
        if (e, x["package"]) in seen:
            raise bad("duplicate package")
        seen.add((e, x["package"]))


def val_change(b, p, st=None):
    v_obj(b, ["day"], ["criticality", "windows"]); v_day(b["day"])
    if "criticality" not in b and "windows" not in b:
        raise bad("nothing to change")
    if "criticality" in b:
        v_int(b["criticality"], 1, 5, "criticality")
    if "windows" in b:
        v_windows(b["windows"])


def val_plan(b, p, st=None):
    v_obj(b, ["day", "slots"]); v_day(b["day"]); v_int(b["slots"], 0, 1000, "slots")


def val_freeze(b, p, st=None):
    v_obj(b, ["deployment_id", "from", "until", "day"])
    v_id(b["deployment_id"]); v_day(b["day"]); v_day(b["from"]); v_day(b["until"])
    if b["from"] < b["day"] or b["until"] < b["from"]:
        raise bad("freeze days")


def val_token(b, p, st=None):
    v_obj(b, ["token", "day"], ["team_id", "role", "feed", "scanner"])
    v_day(b["day"])
    if not isinstance(b["token"], str) or not b["token"]:
        raise bad("token")
    sel = [k for k in ("role", "feed", "scanner") if k in b]
    if len(sel) > 1:
        raise bad("exactly one of role/feed/scanner")
    if "team_id" in b:
        v_id(b["team_id"])
    if sel:
        k = sel[0]
        if k == "role":
            if b["role"] not in ("feed", "scanner", "team"):
                raise bad("role")
            if b["role"] == "team" and "team_id" not in b:
                raise bad("team_id")
        elif b[k] is not True:
            raise bad(k)
    elif "team_id" not in b:
        raise bad("team_id")


NEW4 = ("amended_day", "withdrawn_day", "accepted_until")
STRIP = {1: ("ecosystem", "requires", "via") + NEW4, 2: ("requires", "via") + NEW4, 3: NEW4}


def strip_keys(o, keys):
    """Drop keys an older service did not write in its responses."""
    if isinstance(o, dict):
        return {k: strip_keys(v, keys) for k, v in o.items() if k not in keys}
    if isinstance(o, list):
        return [strip_keys(x, keys) for x in o]
    return o


def err(code, msg=""):
    return {"error": {"code": code, "message": msg or code}}


class View:
    """The fleet as the accepted requests, taken in moment order (day, then
    acceptance order), say it was. Rebuilt whenever a late scan lands in the past."""

    def __init__(self, st):
        self.pk, self.pk_days, self.pk_vals = {}, {}, {}
        self.cr_days, self.cr_vals = {}, {}
        for d in st.reset_body["deployments"]:
            k = d["deployment_id"]
            self.pk[k] = {}
            self.pk_days[k], self.pk_vals[k] = [-1], [{}]
            self.cr_days[k] = [-1]
            self.cr_vals[k] = [(d["criticality"], list(d["windows"]))]
        self.adv = {}
        self.by_pkg = {}
        self.open = {}            # (dep, aid) -> run
        self.runs = []            # every run of an exposure
        self.expl = {}            # aid -> exploited_day
        self.acc = {}             # (dep, aid) -> [(from, until)]
        self.last = (-1, -1)

    def recompute(self, dep, aid, day):
        a = self.adv.get(aid)
        holds = False
        if a is not None and a["withdrawn"] is None:
            ent = self.pk[dep].get(a["key"])
            holds = ent is not None and State.inside(ent[1], a["ranges"])
        run = self.open.get((dep, aid))
        if holds and run is None:
            r = {"dep": dep, "adv": aid, "opened_day": day, "closed_day": None}
            self.open[(dep, aid)] = r
            self.runs.append(r)
        elif not holds and run is not None:
            run["closed_day"] = day
            del self.open[(dep, aid)]

    def redo_advisory(self, aid, day):
        key = self.adv[aid]["key"]
        for dep, pk in self.pk.items():
            if key in pk:
                self.recompute(dep, aid, day)

    def feed(self, ev):
        k, day = ev["kind"], ev["day"]
        self.last = (day, ev["seq"])
        if k == "scan":
            dep, new = ev["dep"], ev["pk"]
            old = self.pk[dep]
            self.pk[dep] = new
            self.pk_days[dep].append(day)
            self.pk_vals[dep].append(new)
            for key in set(old) | set(new):
                for aid in self.by_pkg.get(key, ()):
                    self.recompute(dep, aid, day)
        elif k == "pub":
            aid = ev["aid"]
            self.adv[aid] = {"key": ev["key"], "ranges": ev["ranges"], "withdrawn": None,
                             "sev_days": [-1], "sev_vals": [ev["sev"]]}
            self.by_pkg.setdefault(ev["key"], []).append(aid)
            self.redo_advisory(aid, day)
        elif k == "amend":
            a = self.adv[ev["aid"]]
            if ev["ranges"] is not None:
                a["ranges"] = ev["ranges"]
            if ev["sev"] is not None:
                a["sev_days"].append(day)
                a["sev_vals"].append(ev["sev"])
            self.redo_advisory(ev["aid"], day)
        elif k == "withdraw":
            self.adv[ev["aid"]]["withdrawn"] = day
            self.redo_advisory(ev["aid"], day)
        elif k == "flag":
            self.expl[ev["aid"]] = ev["since"]
        elif k == "change":
            self.cr_days[ev["dep"]].append(day)
            self.cr_vals[ev["dep"]].append((ev["crit"], ev["windows"]))
        elif k == "accept":
            self.acc.setdefault((ev["dep"], ev["aid"]), []).append((ev["from"], ev["until"]))


# ---------- state ----------
class State:
    def __init__(self, reset):
        self.reset_body = reset
        self.tokens = {}          # token -> caller ("feed"/"scanner"/"ops"/("team", id))
        self.caller_token = {}
        self.ever = set()
        self.teams = set()
        for t in reset["teams"]:
            self.teams.add(t["team_id"])
            self._settok(("team", t["team_id"]), t["token"])
        self._settok("feed", reset["feed_token"])
        self._settok("scanner", reset["scanner_token"])
        self._settok("ops", reset["ops_token"])
        self.deps = {}
        for d in reset["deployments"]:
            self.deps[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None, "freezes": []}
        self.releases = {}        # (eco, pkg) -> sorted [Ver]
        self.relrec = {}          # (eco, pkg) -> {Ver: record}
        self.advs = {}
        self.adv_rng = {}         # advisory_id -> [(Ver|None, Ver|None)]
        self.adv_by_pkg = {}
        self.events = []          # accepted requests that move the model, in order
        self.kviews = {}          # prefix length -> View
        self.floor = 0            # earliest day as_of may name after a legacy import
        self.n_req = 0            # releases that carry requirements
        self.via_cache = {}
        self.plans = {}
        self.max_day = 0
        self.idem = {}
        self.entries = []
        self.view = View(self)

    def _settok(self, caller, token):
        old = self.caller_token.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.caller_token[caller] = token
        self.ever.add(token)

    # idempotent execution of a mutating call
    def run(self, caller, key, path, name, params, body, legacy=0):
        scope = self.idem.setdefault(caller, {})
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        e = scope.get(key)
        if e is not None:
            if e["path"] == path and e["body"] == canon:
                return e["status"], e["resp"], False
            return 409, err("idempotency_key_reuse"), False
        try:
            low = self.max_day - (14 if name == "scans" else 0)
            if name == "scans":
                low = max(low, self.floor)
            if body["day"] < low:
                raise ApiError(409, "stale_time")
            n_ev = len(self.events)
            status, resp = getattr(self, "do_" + name)(params, body)
            if len(self.events) == n_ev:      # every accepted request has a place in the order
                self.emit({"kind": "noop", "day": body["day"]})
            self.max_day = max(self.max_day, body["day"])
        except ApiError as ex:
            status, resp = ex.status, err(ex.code, ex.message)
        stored = strip_keys(resp, STRIP[legacy]) if legacy else resp
        if legacy:
            self.floor = max(self.floor, self.max_day)
        scope[key] = {"path": path, "body": canon, "status": status, "resp": stored}
        ent = {"c": caller, "k": key, "p": path, "n": name, "a": params, "b": body}
        if legacy:
            ent["l"] = legacy
        self.entries.append(ent)
        return status, resp, True

    def dep_out(self, d, D=None):
        if D is None:
            crit, win, pk, lsd = d["criticality"], d["windows"], d["packages"], d["last_scan_day"]
        else:
            v, k = self.view, d["deployment_id"]
            crit, win = v.cr_vals[k][bisect.bisect_right(v.cr_days[k], D) - 1]
            j = bisect.bisect_right(v.pk_days[k], D) - 1
            pk = v.pk_vals[k][j]
            lsd = v.pk_days[k][j] if j > 0 else None
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": crit, "windows": win,
                "packages": [{"ecosystem": e, "package": p, "version": v[0]}
                             for (e, p), v in sorted(pk.items())],
                "last_scan_day": lsd}

    def via_map(self, pk):
        """key -> names of the top-level packages that bring it in."""
        hit = self.via_cache.get(id(pk))
        if hit is not None and hit[0] is pk:
            return hit[1]
        adj = {k: [] for k in pk}
        reqd = set()
        for k, (_, ver) in pk.items():
            for rn, lo, hi in self.relrec[k][ver]["requires"]:
                t = (k[0], rn)
                if t in pk:
                    adj[k].append(t)
                    reqd.add(t)
        out = {}
        for top in sorted(k for k in pk if k not in reqd):
            seen, stack = {top}, [top]
            while stack:
                for n in adj[stack.pop()]:
                    if n not in seen:
                        seen.add(n)
                        stack.append(n)
            for k in seen:
                out.setdefault(k, []).append(top)
        res = {}
        for k, tops in out.items():
            names = []
            for t in sorted(tops):
                if t[1] not in names:
                    names.append(t[1])
            res[k] = names
        self.via_cache[id(pk)] = (pk, res)
        return res

    @staticmethod
    def adv_out(a):
        return {k: a[k] for k in ("advisory_id", "ecosystem", "package", "ranges",
                                  "severity", "likelihood", "published_day",
                                  "exploited_day", "amended_day", "withdrawn_day")}

    @staticmethod
    def inside(v, rng):
        for lo, hi in rng:
            if (lo is None or not v < lo) and (hi is None or v < hi):
                return True
        return False

    @staticmethod
    def fix_days(sev):
        return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

    # ---- reading the model ----
    def emit(self, ev):
        ev["seq"] = len(self.events)
        self.events.append(ev)
        if (ev["day"], ev["seq"]) > self.view.last:
            self.view.feed(ev)
        else:
            self.view = self.build_view(self.events)
        for dep, d in self.deps.items():
            d["packages"] = self.view.pk[dep]

    def build_view(self, events):
        v = View(self)
        for ev in sorted(events, key=lambda e: (e["day"], e["seq"])):
            v.feed(ev)
        return v

    def view_for(self, known):
        if known is None:
            return self.view
        n = len(self.events)
        for i, e in enumerate(self.events):
            if e["day"] > known:
                n = i
                break
        if n == len(self.events):
            return self.view
        if n not in self.kviews:
            self.kviews[n] = self.build_view(self.events[:n])
        return self.kviews[n]

    @staticmethod
    def sev_at(view, aid, D):
        a = view.adv[aid]
        return a["sev_vals"][bisect.bisect_right(a["sev_days"], D) - 1]

    @staticmethod
    def accepted_until(view, dep, aid, D):
        best = None
        for f, u in view.acc.get((dep, aid), ()):
            if f <= D <= u and (best is None or u > best):
                best = u
        return best

    def open_at(self, view, D):
        return [r for r in view.runs if r["opened_day"] <= D
                and (r["closed_day"] is None or r["closed_day"] > D)]

    def fix_by(self, view, r, D):
        return r["opened_day"] + self.fix_days(self.sev_at(view, r["adv"], D))

    def weight_v(self, view, r, D):
        dep, aid = r["dep"], r["adv"]
        if self.accepted_until(view, dep, aid, D) is not None:
            return 0
        k = bisect.bisect_right(view.cr_days[dep], D) - 1
        w = view.cr_vals[dep][k][0] * self.sev_at(view, aid, D)
        e = view.expl.get(aid)
        if e is not None and e <= D:
            w *= 10
        if D > self.fix_by(view, r, D):
            w *= 5
        return w

    def exp_row(self, view, r, D):
        dep, aid = r["dep"], r["adv"]
        a = self.advs[aid]
        j = bisect.bisect_right(view.pk_days[dep], D) - 1
        pk = view.pk_vals[dep][j]
        key = (a["ecosystem"], a["package"])
        fb = self.fix_by(view, r, D)
        au = self.accepted_until(view, dep, aid, D)
        e = view.expl.get(aid)
        return {"deployment_id": dep, "advisory_id": aid, "ecosystem": a["ecosystem"],
                "package": a["package"], "version": pk[key][0],
                "via": self.via_map(pk).get(key, []),
                "opened_day": r["opened_day"], "fix_by": fb,
                "exploited": e is not None and e <= D,
                "overdue": au is None and D > fb, "accepted_until": au}

    # ---- mutations ----
    def do_releases(self, p, b):
        eco, pk = b.get("ecosystem", "plain"), b["package"]
        ver = versions.parse(eco, b["version"])
        recs = self.relrec.setdefault((eco, pk), {})
        if ver in recs:
            raise ApiError(409, "already_released")
        req_in = b.get("requires", [])
        req = [(x["package"],
                versions.parse(eco, x["range"]["introduced"]) if x["range"]["introduced"] is not None else None,
                versions.parse(eco, x["range"]["fixed"]) if x["range"]["fixed"] is not None else None)
               for x in req_in]
        recs[ver] = {"ecosystem": eco, "package": pk, "version": b["version"],
                     "day": b["day"], "yanked": False, "requires": req,
                     "req_out": [{"package": x["package"],
                                  "range": {"introduced": x["range"]["introduced"],
                                            "fixed": x["range"]["fixed"]}} for x in req_in]}
        if req:
            self.n_req += 1
        bisect.insort(self.releases.setdefault((eco, pk), []), ver)
        out = {k: recs[ver][k] for k in ("ecosystem", "package", "version", "day")}
        out["requires"] = recs[ver]["req_out"]
        return 201, {"release": out}

    def do_yanks(self, p, b):
        eco, pk = b.get("ecosystem", "plain"), b["package"]
        ver = versions.parse(eco, b["version"])
        rec = self.relrec.get((eco, pk), {}).get(ver)
        if rec is None:
            raise ApiError(409, "unknown_release")
        if rec["yanked"]:
            raise ApiError(409, "already_yanked")
        rec["yanked"] = True
        return 200, {"yank": {"ecosystem": eco, "package": pk,
                              "version": rec["version"], "day": b["day"]}}

    def do_advisories(self, p, b):
        aid = b["advisory_id"]
        if aid in self.advs:
            raise ApiError(409, "already_exists")
        eco = b.get("ecosystem", "plain")
        a = {"advisory_id": aid, "ecosystem": eco, "package": b["package"],
             "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                        for r in b["ranges"]],
             "severity": b["severity"], "likelihood": b["likelihood"],
             "published_day": b["day"], "exploited_day": None,
             "amended_day": None, "withdrawn_day": None}
        rng = [(versions.parse(eco, r["introduced"]) if r["introduced"] is not None else None,
                versions.parse(eco, r["fixed"]) if r["fixed"] is not None else None)
               for r in b["ranges"]]
        self.advs[aid] = a
        self.adv_rng[aid] = rng
        self.emit({"kind": "pub", "aid": aid, "key": (eco, a["package"]), "ranges": rng,
                   "sev": a["severity"], "day": b["day"]})
        return 201, {"advisory": self.adv_out(a)}

    def do_exploited(self, p, b):
        a = self.advs[p["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        if a["exploited_day"] is not None:
            raise ApiError(409, "already_exploited")
        since = b.get("since", b["day"])
        if since < a["published_day"]:
            raise ApiError(409, "before_publication")
        a["exploited_day"] = since
        self.emit({"kind": "flag", "aid": a["advisory_id"], "since": since, "day": b["day"]})
        return 200, {"advisory": self.adv_out(a)}

    def do_amendments(self, p, b):
        a = self.advs[p["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        ev = {"kind": "amend", "aid": a["advisory_id"], "ranges": None, "sev": None,
              "day": b["day"]}
        if "ranges" in b:
            a["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                           for r in b["ranges"]]
            eco = a["ecosystem"]
            self.adv_rng[a["advisory_id"]] = ev["ranges"] = [
                (versions.parse(eco, r["introduced"]) if r["introduced"] is not None else None,
                 versions.parse(eco, r["fixed"]) if r["fixed"] is not None else None)
                for r in b["ranges"]]
        if "severity" in b:
            a["severity"] = ev["sev"] = b["severity"]
        a["amended_day"] = b["day"]
        self.emit(ev)
        return 200, {"advisory": self.adv_out(a)}

    def do_withdrawal(self, p, b):
        a = self.advs[p["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn")
        a["withdrawn_day"] = b["day"]
        self.emit({"kind": "withdraw", "aid": a["advisory_id"], "day": b["day"]})
        return 200, {"advisory": self.adv_out(a)}

    def do_acceptances(self, p, b):
        if (b["deployment_id"], b["advisory_id"]) not in self.view.open:
            raise ApiError(409, "not_exposed")
        self.emit({"kind": "accept", "dep": b["deployment_id"], "aid": b["advisory_id"],
                   "from": b["day"], "until": b["until"], "day": b["day"]})
        return 201, {"acceptance": {"deployment_id": b["deployment_id"],
                                    "advisory_id": b["advisory_id"],
                                    "from": b["day"], "until": b["until"]}}

    def do_scans(self, p, b):
        did = p["deployment_id"]
        new = {}
        for x in b["packages"]:
            eco = x.get("ecosystem", "plain")
            ver = versions.parse(eco, x["version"])
            if ver not in self.relrec.get((eco, x["package"]), {}):
                raise ApiError(409, "unknown_release")
            new[(eco, x["package"])] = (x["version"], ver)
        d = self.deps[did]
        d["last_scan_day"] = b["day"] if d["last_scan_day"] is None \
            else max(d["last_scan_day"], b["day"])
        self.emit({"kind": "scan", "dep": did, "pk": new, "day": b["day"]})
        return 200, {"deployment": self.dep_out(d)}

    def do_changes(self, p, b):
        d = self.deps[p["deployment_id"]]
        if "criticality" in b:
            d["criticality"] = b["criticality"]
        if "windows" in b:
            d["windows"] = list(b["windows"])
        self.emit({"kind": "change", "dep": d["deployment_id"], "crit": d["criticality"],
                   "windows": list(d["windows"]), "day": b["day"]})
        return 200, {"deployment": self.dep_out(d)}

    def do_freezes(self, p, b):
        d = self.deps[b["deployment_id"]]
        d["freezes"].append((b["from"], b["until"]))
        return 201, {"freeze": {"deployment_id": b["deployment_id"], "from": b["from"],
                                "until": b["until"], "day": b["day"]}}

    def do_tokens(self, p, b):
        sel = b.get("role")
        if sel is None:
            sel = "feed" if b.get("feed") else "scanner" if b.get("scanner") else "team"
        if sel == "team":
            if b["team_id"] not in self.teams:
                raise ApiError(404, "not_found", "team")
            caller = ("team", b["team_id"])
        else:
            if "team_id" in b and b["team_id"] not in self.teams:
                raise ApiError(404, "not_found", "team")
            caller = sel
        if b["token"] in self.ever:
            raise ApiError(409, "token_taken")
        self._settok(caller, b["token"])
        return 200, {"token": {"team_id": b["team_id"] if sel == "team" else None,
                               "day": b["day"]}}

    def do_plans(self, p, b):
        d, slots = b["day"], b["slots"]
        if d in self.plans:
            raise ApiError(409, "already_planned")
        deadline = time.monotonic() + 0.6
        budget = [60000]
        work = []
        view = self.view
        for (dep, aid), r in view.open.items():
            D = self.deps[dep]
            if d % 7 not in D["windows"]:
                continue
            if any(lo <= d <= hi for lo, hi in D["freezes"]):
                continue
            if self.accepted_until(view, dep, aid, d) is not None:
                continue
            a = self.advs[aid]
            w = D["criticality"] * a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= d:
                w *= 10
            if d > r["opened_day"] + self.fix_days(a["severity"]):
                w *= 5
            work.append((-w, dep, aid))
        work.sort()
        work = [(dep, aid) for _, dep, aid in work]
        U = {}                    # dep -> {(eco, pkg): (Ver, rec)}
        slotset, chosen, ups = set(), set(), []
        advs, relrec, releases = self.advs, self.relrec, self.releases
        anyreq = self.n_req > 0

        def inr(v, lo, hi):
            return (lo is None or not v < lo) and (hi is None or v < hi)

        def violation(dep, S):
            up = dict(U.get(dep, ()))
            up.update(S)
            base = self.deps[dep]["packages"]

            def F(k):
                u = up.get(k)
                if u:
                    return u[0]
                return base[k][1] if k in base else None
            for k in sorted(up):
                for rn, lo, hi in up[k][1]["requires"]:
                    rk = (k[0], rn)
                    v = F(rk)
                    if v is None or not inr(v, lo, hi):
                        return ("A", k, rk, lo, hi)
            for yk in sorted(set(base) | set(up)):
                u = up.get(yk)
                rec = u[1] if u else relrec[yk][base[yk][1]]
                for rn, lo, hi in rec["requires"]:
                    xk = (yk[0], rn)
                    if xk in up and not inr(F(xk), lo, hi):
                        return ("B", yk, xk, lo, hi)
            return None

        def skey(dep, k, ver):
            return ("p", dep, k[1]) if k[0] == "plain" else (k[0], k[1], ver)

        def fits(dep, S):
            new = {skey(dep, k, v[0]) for k, v in S.items()}
            return len(slotset | new) <= slots

        def upgrades(dep, k):
            """Released, unyanked versions of k newer than what dep runs, oldest first."""
            run = self.deps[dep]["packages"][k][1]
            recs = relrec[k]
            return [(v, recs[v]) for v in releases[k] if run < v and not recs[v]["yanked"]]

        def dfs(dep, S, limit):
            budget[0] -= 1
            if budget[0] < 0 or time.monotonic() > deadline:
                return None
            viol = violation(dep, S) if anyreq else None
            if viol is None:
                return S if fits(dep, S) else None
            if len(S) >= limit:
                return None
            typ, x, y, lo, hi = viol
            done = U.get(dep, {})
            base = self.deps[dep]["packages"]
            if typ == "A":
                k = y
                if k in S or k in done or k not in base:
                    return None
                for v, rec in upgrades(dep, k):
                    if inr(v, lo, hi):
                        S2 = dict(S); S2[k] = (v, rec)
                        r = dfs(dep, S2, limit)
                        if r:
                            return r
                return None
            k = x
            if k in S or k in done:
                return None
            for v, rec in upgrades(dep, k):
                ok = True
                for rn, lo2, hi2 in rec["requires"]:
                    if (y[0], rn) == y:
                        u = S.get(y) or done.get(y)
                        cur = u[0] if u else base[y][1]
                        ok = inr(cur, lo2, hi2)
                if ok:
                    S2 = dict(S); S2[k] = (v, rec)
                    r = dfs(dep, S2, limit)
                    if r:
                        return r
            return None

        def try_add(dep, aid, kmax):
            a = advs[aid]
            k = (a["ecosystem"], a["package"])
            if (dep, k) in chosen:
                return False
            rng = self.adv_rng[aid]
            cands = [(v, rec) for v, rec in upgrades(dep, k) if not self.inside(v, rng)]
            for limit in range(1, kmax + 1):
                for v, rec in cands:
                    S = dfs(dep, {k: (v, rec)}, limit)
                    if S:
                        U.setdefault(dep, {}).update(S)
                        for sk, (sv, srec) in S.items():
                            chosen.add((dep, sk))
                            slotset.add(skey(dep, sk, sv))
                            ups.append({"deployment_id": dep, "ecosystem": sk[0],
                                        "package": sk[1], "version": srec["version"]})
                        return True
                    if budget[0] < 0:
                        return False
            return False

        if slots > 0:
            while True:
                added = False
                for dep, aid in work:
                    if try_add(dep, aid, 1):
                        added = True
                if added:
                    work = [(dep, aid) for dep, aid in work
                            if (dep, (advs[aid]["ecosystem"], advs[aid]["package"])) not in chosen]
                    continue
                if not anyreq or budget[0] < 0:
                    break
                for dep, aid in work:
                    if try_add(dep, aid, 6):
                        added = True
                        break
                if not added:
                    break
        plan = {"day": d, "slots": slots, "upgrades": ups}
        self.plans[d] = plan
        return 201, {"plan": plan}


ROUTES = [
    ("POST", r"/releases", "releases", {"feed"}, val_release),
    ("POST", r"/yanks", "yanks", {"feed"}, val_yank),
    ("POST", r"/advisories", "advisories", {"feed"}, val_advisory),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", {"feed"}, val_exploit),
    ("POST", r"/advisories/([^/]+)/amendments", "amendments", {"feed"}, val_amend),
    ("POST", r"/advisories/([^/]+)/withdrawal", "withdrawal", {"feed"}, val_day_only),
    ("POST", r"/acceptances", "acceptances", {"team", "ops"}, val_accept),
    ("GET", r"/advisories/([^/]+)", "get_adv", {"ops"}, None),
    ("POST", r"/deployments/([^/]+)/scans", "scans", {"scanner"}, val_scan),
    ("GET", r"/deployments/([^/]+)", "get_dep", {"team", "ops"}, None),
    ("POST", r"/deployments/([^/]+)/changes", "changes", {"ops"}, val_change),
    ("POST", r"/freezes", "freezes", {"team", "ops"}, val_freeze),
    ("GET", r"/exposures", "get_exp", {"team", "ops"}, None),
    ("POST", r"/plans", "plans", {"ops"}, val_plan),
    ("GET", r"/summary", "summary", {"ops"}, None),
    ("POST", r"/tokens", "tokens", {"ops"}, val_token),
]
ROUTES = [(m, re.compile(p), n, r, v) for m, p, n, r, v in ROUTES]
MUTATIONS = {r[2]: r[4] for r in ROUTES if r[4]}


def norm_caller(c):
    return tuple(c) if isinstance(c, list) else c


# ---------- persistence ----------
class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = None
        self.fh = None
        os.makedirs(DATA_DIR, exist_ok=True)
        self.load()

    @staticmethod
    def build(doc):
        if not isinstance(doc, dict) or doc.get("format") not in (FORMAT, FORMAT_V1, FORMAT_V2, FORMAT_V3):
            raise bad("not an export")
        v_obj(doc, ["format", "reset", "entries"])
        level = {FORMAT_V1: 1, FORMAT_V2: 2, FORMAT_V3: 3, FORMAT: 0}[doc["format"]]
        st = State(val_reset(doc["reset"]))
        if not isinstance(doc["entries"], list):
            raise bad("entries")
        for e in doc["entries"]:
            v_obj(e, ["c", "k", "p", "n", "a", "b"], ["l"])
            c = norm_caller(e["c"])
            ok = c in ("feed", "scanner", "ops") or (
                isinstance(c, tuple) and len(c) == 2 and c[0] == "team"
                and isinstance(c[1], str) and c[1] in st.teams)
            if not ok or not isinstance(e["k"], str) or not isinstance(e["p"], str) \
                    or not isinstance(e["a"], dict) or not isinstance(e["b"], dict) \
                    or e["n"] not in MUTATIONS or (level == 1 and e["n"] in ("yanks", "freezes")) \
                    or e.get("l", 0) not in (0, 1, 2, 3):
                raise bad("entry")
            MUTATIONS[e["n"]](e["b"], e["a"], st)
            st.run(c, e["k"], e["p"], e["n"], e["a"], e["b"], int(e.get("l") or level))
        return st

    def load(self):
        if not os.path.exists(LOG_PATH):
            return
        with open(LOG_PATH, "rb") as f:
            lines = f.read().split(b"\n")
        if not lines or not lines[0]:
            return
        st = self.build(json.loads(lines[0]))
        for ln in lines[1:]:
            if not ln:
                continue
            try:
                e = json.loads(ln)
            except ValueError:
                break
            st.run(norm_caller(e["c"]), e["k"], e["p"], e["n"], e["a"], e["b"],
                   int(e.get("l") or 0))
        self.state = st
        self.write_base()

    def write_base(self):
        st = self.state
        doc = {"format": FORMAT, "reset": st.reset_body, "entries": st.entries}
        tmp = LOG_PATH + ".tmp"
        with open(tmp, "wb") as f:
            f.write(json.dumps(doc).encode() + b"\n")
            f.flush(); os.fsync(f.fileno())
        if self.fh:
            self.fh.close()
        os.replace(tmp, LOG_PATH)
        try:
            dfd = os.open(DATA_DIR, os.O_RDONLY)
            os.fsync(dfd); os.close(dfd)
        except OSError:
            pass
        self.fh = open(LOG_PATH, "ab")

    def append(self, e):
        self.fh.write(json.dumps(e).encode() + b"\n")
        self.fh.flush()
        os.fsync(self.fh.fileno())


STORE = None
with open(os.path.join(HERE, "dashboard.html"), "rb") as _f:
    DASHBOARD = _f.read()


# ---------- HTTP ----------
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, obj=None):
        ctype = "application/json"
        if isinstance(obj, bytes):
            data, ctype = obj, "text/html; charset=utf-8"
        else:
            data = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(status)
        if data:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    do_PUT = do_DELETE = do_PATCH = lambda self: self.dispatch("OTHER")

    def dispatch(self, method):
        raw = self.read_body()
        try:
            status, obj = self.route(method, raw)
        except ApiError as e:
            status, obj = e.status, err(e.code, e.message)
        except Exception as e:  # pragma: no cover
            status, obj = 500, err("internal_error", str(e))
        self.send(status, obj)

    def parse(self, raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise bad("malformed body")

    def route(self, method, raw):
        u = urlsplit(self.path)
        path = u.path
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard" and method == "GET":
            return 200, DASHBOARD
        if path.startswith("/_test/"):
            return self.test_endpoint(method, path, raw)
        with STORE.lock:
            return self.api(method, path, u.query, raw)

    def test_endpoint(self, method, path, raw):
        S = STORE
        with S.lock:
            if path == "/_test/reset" and method == "POST":
                try:
                    st = State(val_reset(self.parse(raw)))
                except ApiError:
                    raise
                except Exception:
                    raise bad("invalid reset")
                S.state = st
                S.write_base()
                return 204, None
            if path == "/_test/export" and method == "GET":
                if S.state is None:
                    raise ApiError(409, "not_ready", "no state")
                st = S.state
                return 200, {"format": FORMAT, "reset": st.reset_body,
                             "entries": st.entries}
            if path == "/_test/import" and method == "POST":
                try:
                    st = S.build(self.parse(raw))
                except ApiError:
                    raise
                except Exception:
                    raise bad("invalid import")
                S.state = st
                S.write_base()
                return 204, None
        raise ApiError(404, "not_found")

    def api(self, method, path, query, raw):
        S = STORE
        st = S.state
        auth = self.headers.get("Authorization", "")
        tok = auth[7:] if auth.startswith("Bearer ") else None
        caller = st.tokens.get(tok) if (st and tok) else None
        if caller is None:
            raise ApiError(401, "unauthenticated")
        role = caller[0] if isinstance(caller, tuple) else caller
        match = None
        for m, rx, name, roles, val in ROUTES:
            if m == method:
                mm = rx.fullmatch(path)
                if mm:
                    match = (name, roles, val, mm)
                    break
        if not match:
            raise ApiError(404, "not_found")
        name, roles, val, mm = match
        if role not in roles:
            raise ApiError(403, "forbidden")
        params = {}
        if name in ("exploited", "get_adv", "amendments", "withdrawal"):
            params["advisory_id"] = mm.group(1)
            if mm.group(1) not in st.advs:
                raise ApiError(404, "not_found")
        elif name in ("scans", "get_dep", "changes"):
            did = mm.group(1)
            params["deployment_id"] = did
            d = st.deps.get(did)
            if d is None or (role == "team" and d["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        if method == "GET":
            return self.read(st, name, role, caller, params, query)
        body = self.parse(raw)
        if name in ("freezes", "acceptances") and isinstance(body, dict) \
                and isinstance(body.get("deployment_id"), str):
            d = st.deps.get(body["deployment_id"])
            if d is None or (role == "team" and d["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        try:
            val(body, params, st)
        except ApiError:
            raise
        except Exception:
            raise bad("invalid body")
        key = self.headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            raise bad("Idempotency-Key")
        status, resp, new = st.run(caller, key, path, name, params, body)
        if new:
            S.append(st.entries[-1])
        return status, resp

    def read(self, st, name, role, caller, params, query):
        q = parse_qs(query, keep_blank_values=True)

        def day_param(name, lo, hi):
            v = q[name][-1]
            if not re.fullmatch(r"[0-9]{1,9}", v) or not lo <= int(v) <= hi:
                raise bad(name)
            return int(v)

        def as_of():
            if "as_of" not in q:
                return None
            return day_param("as_of", st.floor, st.max_day)
        if name == "get_adv":
            return 200, {"advisory": st.adv_out(st.advs[params["advisory_id"]])}
        if name == "get_dep":
            return 200, {"deployment": st.dep_out(st.deps[params["deployment_id"]], as_of())}
        limit, after, dep, eco = 100, None, None, None
        if name == "get_exp":
            if "limit" in q:
                s = q["limit"][-1]
                if not re.fullmatch(r"[0-9]{1,9}", s) or not 1 <= int(s) <= 500:
                    raise bad("limit")
                limit = int(s)
            if "after" in q:
                parts = q["after"][-1].split("/")
                if len(parts) != 2 or not all(ID_RE.fullmatch(x) for x in parts):
                    raise bad("after")
                after = tuple(parts)
        D = as_of()
        known = None
        if "known" in q:
            if D is None:
                raise bad("known")
            known = day_param("known", max(D, st.floor), st.max_day)
        view = st.view_for(known)
        day = st.max_day if D is None else D
        if name == "summary":
            rows = [st.exp_row(view, r, day) for r in st.open_at(view, day)]
            return 200, {
                "day": day, "open_exposures": len(rows),
                "overdue": sum(1 for x in rows if x["overdue"]),
                "exploited_open": sum(1 for x in rows if x["exploited"]),
                "risk": sum(st.weight_v(view, r, day) for r in st.open_at(view, day))}
        if "ecosystem" in q:
            eco = q["ecosystem"][-1]
            if eco not in ECOS:
                raise bad("ecosystem")
        if "deployment_id" in q:
            dep = q["deployment_id"][-1]
            d = st.deps.get(dep)
            if d is None or (role == "team" and d["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        recs = [r for r in st.open_at(view, day)
                if (dep is None or r["dep"] == dep)
                and (eco is None or st.advs[r["adv"]]["ecosystem"] == eco)
                and (role != "team" or st.deps[r["dep"]]["team_id"] == caller[1])
                and (after is None or (r["dep"], r["adv"]) > after)]
        recs.sort(key=lambda r: (r["dep"], r["adv"]))
        return 200, {"exposures": [st.exp_row(view, r, day) for r in recs[:limit]],
                     "has_more": len(recs) > limit}


def main():
    global STORE
    STORE = Store()
    port = int(os.environ.get("PORT", "8080"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    srv.daemon_threads = True
    srv.request_queue_size = 128
    srv.serve_forever()


if __name__ == "__main__":
    main()
