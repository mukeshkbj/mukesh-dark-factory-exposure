"""Exposure service (stage 2): stdlib-only HTTP API with an fsync'd append-only log."""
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
FORMAT = "exposure-export-2"
FORMAT_V1 = "exposure-export-1"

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


def val_release(b, p):
    v_obj(b, ["package", "version", "day"], ["ecosystem"])
    e = v_eco(b)
    v_name(b["package"]); v_ver(e, b["version"]); v_day(b["day"])


def val_yank(b, p):
    val_release(b, p)


def val_advisory(b, p):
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
        v_obj(x, ["introduced", "fixed"])
        lo = hi = None
        if x["introduced"] is not None:
            lo = v_ver(e, x["introduced"])
        if x["fixed"] is not None:
            hi = v_ver(e, x["fixed"])
        if lo is not None and hi is not None and not lo < hi:
            raise bad("range order")


def val_day_only(b, p):
    v_obj(b, ["day"]); v_day(b["day"])


def val_scan(b, p):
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


def val_change(b, p):
    v_obj(b, ["day"], ["criticality", "windows"]); v_day(b["day"])
    if "criticality" not in b and "windows" not in b:
        raise bad("nothing to change")
    if "criticality" in b:
        v_int(b["criticality"], 1, 5, "criticality")
    if "windows" in b:
        v_windows(b["windows"])


def val_plan(b, p):
    v_obj(b, ["day", "slots"]); v_day(b["day"]); v_int(b["slots"], 0, 1000, "slots")


def val_freeze(b, p):
    v_obj(b, ["deployment_id", "from", "until", "day"])
    v_id(b["deployment_id"]); v_day(b["day"]); v_day(b["from"]); v_day(b["until"])
    if b["from"] < b["day"] or b["until"] < b["from"]:
        raise bad("freeze days")


def val_token(b, p):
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


def strip_eco(o):
    """Drop 'ecosystem' keys: how a stage-1 service wrote its responses."""
    if isinstance(o, dict):
        return {k: strip_eco(v) for k, v in o.items() if k != "ecosystem"}
    if isinstance(o, list):
        return [strip_eco(x) for x in o]
    return o


def err(code, msg=""):
    return {"error": {"code": code, "message": msg or code}}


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
        self.exp = {}             # (dep, adv) -> {"opened_day","fix_by"}
        self.exp_by_dep = {}
        self.plans = {}
        self.max_day = 0
        self.idem = {}
        self.entries = []

    def _settok(self, caller, token):
        old = self.caller_token.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.caller_token[caller] = token
        self.ever.add(token)

    # idempotent execution of a mutating call
    def run(self, caller, key, path, name, params, body, legacy=False):
        scope = self.idem.setdefault(caller, {})
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"))
        e = scope.get(key)
        if e is not None:
            if e["path"] == path and e["body"] == canon:
                return e["status"], e["resp"], False
            return 409, err("idempotency_key_reuse"), False
        try:
            if body["day"] < self.max_day:
                raise ApiError(409, "stale_time")
            status, resp = getattr(self, "do_" + name)(params, body)
            self.max_day = max(self.max_day, body["day"])
        except ApiError as ex:
            status, resp = ex.status, err(ex.code, ex.message)
        stored = strip_eco(resp) if legacy else resp
        scope[key] = {"path": path, "body": canon, "status": status, "resp": stored}
        ent = {"c": caller, "k": key, "p": path, "n": name, "a": params, "b": body}
        if legacy:
            ent["l"] = True
        self.entries.append(ent)
        return status, resp, True

    def dep_out(self, d):
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": d["windows"],
                "packages": [{"ecosystem": e, "package": p, "version": v[0]}
                             for (e, p), v in sorted(d["packages"].items())],
                "last_scan_day": d["last_scan_day"]}

    @staticmethod
    def adv_out(a):
        return {k: a[k] for k in ("advisory_id", "ecosystem", "package", "ranges",
                                  "severity", "likelihood", "published_day",
                                  "exploited_day")}

    @staticmethod
    def inside(v, rng):
        for lo, hi in rng:
            if (lo is None or not v < lo) and (hi is None or v < hi):
                return True
        return False

    @staticmethod
    def fix_days(sev):
        return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

    def open_exp(self, dep, adv, day):
        self.exp[(dep, adv["advisory_id"])] = {
            "opened_day": day, "fix_by": day + self.fix_days(adv["severity"])}
        self.exp_by_dep.setdefault(dep, set()).add(adv["advisory_id"])

    def weight(self, dep, adv, d):
        ex = self.exp[(dep, adv)]
        a = self.advs[adv]
        w = self.deps[dep]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= d:
            w *= 10
        if d > ex["fix_by"]:
            w *= 5
        return w

    def exp_out(self, key):
        dep, adv = key
        ex = self.exp[key]
        a = self.advs[adv]
        return {"deployment_id": dep, "advisory_id": adv, "ecosystem": a["ecosystem"],
                "package": a["package"],
                "version": self.deps[dep]["packages"][(a["ecosystem"], a["package"])][0],
                "opened_day": ex["opened_day"], "fix_by": ex["fix_by"],
                "exploited": a["exploited_day"] is not None,
                "overdue": self.max_day > ex["fix_by"]}

    # ---- mutations ----
    def do_releases(self, p, b):
        eco, pk = b.get("ecosystem", "plain"), b["package"]
        ver = versions.parse(eco, b["version"])
        recs = self.relrec.setdefault((eco, pk), {})
        if ver in recs:
            raise ApiError(409, "already_released")
        recs[ver] = {"ecosystem": eco, "package": pk, "version": b["version"],
                     "day": b["day"], "yanked": False}
        bisect.insort(self.releases.setdefault((eco, pk), []), ver)
        return 201, {"release": {k: recs[ver][k]
                                 for k in ("ecosystem", "package", "version", "day")}}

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
             "published_day": b["day"], "exploited_day": None}
        rng = [(versions.parse(eco, r["introduced"]) if r["introduced"] is not None else None,
                versions.parse(eco, r["fixed"]) if r["fixed"] is not None else None)
               for r in b["ranges"]]
        self.advs[aid] = a
        self.adv_rng[aid] = rng
        self.adv_by_pkg.setdefault((eco, a["package"]), []).append(aid)
        for dep, d in self.deps.items():
            v = d["packages"].get((eco, a["package"]))
            if v is not None and self.inside(v[1], rng):
                self.open_exp(dep, a, b["day"])
        return 201, {"advisory": self.adv_out(a)}

    def do_exploited(self, p, b):
        a = self.advs[p["advisory_id"]]
        if a["exploited_day"] is not None:
            raise ApiError(409, "already_exploited")
        a["exploited_day"] = b["day"]
        return 200, {"advisory": self.adv_out(a)}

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
        d["packages"] = new
        d["last_scan_day"] = b["day"]
        for aid in list(self.exp_by_dep.get(did, ())):
            a = self.advs[aid]
            v = new.get((a["ecosystem"], a["package"]))
            if v is None or not self.inside(v[1], self.adv_rng[aid]):
                del self.exp[(did, aid)]
                self.exp_by_dep[did].discard(aid)
        for pk, v in new.items():
            for aid in self.adv_by_pkg.get(pk, ()):
                if (did, aid) not in self.exp and self.inside(v[1], self.adv_rng[aid]):
                    self.open_exp(did, self.advs[aid], b["day"])
        return 200, {"deployment": self.dep_out(d)}

    def do_changes(self, p, b):
        d = self.deps[p["deployment_id"]]
        if "criticality" in b:
            d["criticality"] = b["criticality"]
        if "windows" in b:
            d["windows"] = list(b["windows"])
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
        cands = []
        for (dep, aid) in self.exp:
            D = self.deps[dep]
            if d % 7 not in D["windows"]:
                continue
            if any(lo <= d <= hi for lo, hi in D["freezes"]):
                continue
            cands.append((-self.weight(dep, aid, d), dep, aid))
        cands.sort()
        slotset, chosen, ups = set(), set(), []
        if slots > 0:
            for _, dep, aid in cands:
                a = self.advs[aid]
                eco, pk = a["ecosystem"], a["package"]
                if (dep, eco, pk) in chosen:
                    continue
                run = self.deps[dep]["packages"][(eco, pk)][1]
                rng = self.adv_rng[aid]
                recs = self.relrec[(eco, pk)]
                for ver in self.releases[(eco, pk)]:
                    rec = recs[ver]
                    if not run < ver or rec["yanked"] or self.inside(ver, rng):
                        continue
                    sk = ("p", dep, pk) if eco == "plain" else (eco, pk, ver)
                    if sk not in slotset and len(slotset) + 1 > slots:
                        continue
                    slotset.add(sk)
                    chosen.add((dep, eco, pk))
                    ups.append({"deployment_id": dep, "ecosystem": eco, "package": pk,
                                "version": rec["version"]})
                    break
        plan = {"day": d, "slots": slots, "upgrades": ups}
        self.plans[d] = plan
        return 201, {"plan": plan}


ROUTES = [
    ("POST", r"/releases", "releases", {"feed"}, val_release),
    ("POST", r"/yanks", "yanks", {"feed"}, val_yank),
    ("POST", r"/advisories", "advisories", {"feed"}, val_advisory),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", {"feed"}, val_day_only),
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
        if not isinstance(doc, dict) or doc.get("format") not in (FORMAT, FORMAT_V1):
            raise bad("not an export")
        v_obj(doc, ["format", "reset", "entries"])
        v1 = doc["format"] == FORMAT_V1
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
                    or e["n"] not in MUTATIONS or (v1 and e["n"] in ("yanks", "freezes")):
                raise bad("entry")
            MUTATIONS[e["n"]](e["b"], e["a"])
            st.run(c, e["k"], e["p"], e["n"], e["a"], e["b"], v1 or bool(e.get("l")))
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
                   bool(e.get("l")))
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
        if name in ("exploited", "get_adv"):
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
        if name == "freezes" and isinstance(body, dict) \
                and isinstance(body.get("deployment_id"), str):
            d = st.deps.get(body["deployment_id"])
            if d is None or (role == "team" and d["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        try:
            val(body, params)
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
        if name == "get_adv":
            return 200, {"advisory": st.adv_out(st.advs[params["advisory_id"]])}
        if name == "get_dep":
            return 200, {"deployment": st.dep_out(st.deps[params["deployment_id"]])}
        if name == "summary":
            keys = list(st.exp)
            return 200, {
                "day": st.max_day, "open_exposures": len(keys),
                "overdue": sum(1 for k in keys if st.max_day > st.exp[k]["fix_by"]),
                "exploited_open": sum(1 for k in keys
                                      if st.advs[k[1]]["exploited_day"] is not None),
                "risk": sum(st.weight(k[0], k[1], st.max_day) for k in keys)}
        q = parse_qs(query, keep_blank_values=True)
        limit, after, dep, eco = 100, None, None, None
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
        if "ecosystem" in q:
            eco = q["ecosystem"][-1]
            if eco not in ECOS:
                raise bad("ecosystem")
        if "deployment_id" in q:
            dep = q["deployment_id"][-1]
            d = st.deps.get(dep)
            if d is None or (role == "team" and d["team_id"] != caller[1]):
                raise ApiError(404, "not_found")
        keys = [k for k in st.exp
                if (dep is None or k[0] == dep)
                and (eco is None or st.advs[k[1]]["ecosystem"] == eco)
                and (role != "team" or st.deps[k[0]]["team_id"] == caller[1])
                and (after is None or k > after)]
        keys.sort()
        page = keys[:limit]
        return 200, {"exposures": [st.exp_out(k) for k in page],
                     "has_more": len(keys) > limit}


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
