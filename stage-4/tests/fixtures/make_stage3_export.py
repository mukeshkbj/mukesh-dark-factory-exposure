"""Generates stage3_export.json from a running ACCEPTED stage-3 service: python make_stage3_export.py URL"""
import json, sys, os
os.environ["EXPOSURE_URL"] = sys.argv[1]
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_stage1_compat as t
raw = t._call
t.reset()
reps = []
def rec(method, path, tok, body, key):
    s, b = raw(method, path, tok, body, key=key)
    reps.append({"method": method, "path": path, "token": tok, "body": body, "key": key, "status": s, "response": b})
F, S, O = t.FEED, t.SCAN, t.OPS
rec("POST", "/releases", F, {"package": "libz", "version": "1.0.0", "day": 1}, "R1")
rec("POST", "/releases", F, {"package": "libz", "version": "1.1.0", "day": 1}, "R2")
rec("POST", "/releases", F, {"package": "api", "version": "1.0.0", "day": 1,
    "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]}, "R3")
rec("POST", "/releases", F, {"ecosystem": "heron", "package": "hz", "version": "1.0", "day": 2}, "R4")
rec("POST", "/releases", F, {"ecosystem": "heron", "package": "hz", "version": "2.0", "day": 2}, "R5")
rec("POST", "/releases", F, {"package": "libz", "version": "1.1.0", "day": 2}, "R6")   # 409
rec("POST", "/advisories", F, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}],
    "severity": 75, "likelihood": 100, "day": 3}, "AD1")
rec("POST", "/advisories", F, {"advisory_id": "A2", "ecosystem": "heron", "package": "hz",
    "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 40, "likelihood": 10, "day": 3}, "AD2")
rec("POST", "/deployments/d1/scans", S, {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"},
    {"package": "api", "version": "1.0.0"}, {"ecosystem": "heron", "package": "hz", "version": "1.0"}]}, "S1")
rec("POST", "/deployments/d3/scans", S, {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, "S2")
rec("POST", "/advisories/A1/exploited", F, {"day": 5}, "EX1")
rec("POST", "/deployments/d3/scans", S, {"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]}, "S3")
rec("POST", "/yanks", F, {"package": "libz", "version": "1.1.0", "day": 6}, "Y1")
rec("POST", "/freezes", O, {"deployment_id": "d1", "from": 9, "until": 10, "day": 7}, "FZ1")
rec("POST", "/deployments/d2/changes", O, {"day": 7, "criticality": 4}, "C1")
rec("POST", "/tokens", O, {"team_id": "t1", "token": "rot-t1", "day": 8}, "TK1")
rec("POST", "/plans", O, {"day": 9, "slots": 2}, "P1")
rec("POST", "/releases", F, {"package": "libz", "version": "1.2.0", "day": 8}, "R7")   # stale refusal
paths = [("summary", "/summary", O), ("exposures", "/exposures", O), ("d1", "/deployments/d1", O),
         ("d2", "/deployments/d2", O), ("d3", "/deployments/d3", O), ("adv1", "/advisories/A1", O),
         ("adv2", "/advisories/A2", O), ("team_d1", "/deployments/d1", "rot-t1"),
         ("asof", "/exposures?as_of=9", O), ("sasof", "/summary?as_of=9", O)]
state = {k: raw("GET", p, tok)[1] for k, p, tok in paths}
s, doc = raw("GET", "/_test/export", key=None)
assert s == 200
json.dump({"export": doc, "replays": reps, "state": state, "highest_day": 9,
           "tokens": {"feed": F, "scanner": S, "ops": O, "t1_old": t.T1, "t1": "rot-t1", "t2": t.T2}},
          open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "stage3_export.json"), "w"), indent=1, sort_keys=True)
print("ok", [(r["key"], r["status"]) for r in reps])
