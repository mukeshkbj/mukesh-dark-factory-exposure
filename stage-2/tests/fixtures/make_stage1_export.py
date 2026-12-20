"""Generates stage1_export.json from a running ACCEPTED stage-1 service: python make_stage1_export.py URL"""
import json, sys, os
os.environ["EXPOSURE_URL"] = sys.argv[1]
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_stage1_compat as t
t.reset()
reps = []
def rec(method, path, tok, body, key):
    s, b = t._call(method, path, tok, body, key=key)
    reps.append({"method": method, "path": path, "token": tok, "body": body, "key": key, "status": s, "response": b})
rec("POST", "/releases", t.FEED, {"package": "libz", "version": "1.0.0", "day": 1}, "R1")
rec("POST", "/releases", t.FEED, {"package": "libz", "version": "1.2.0", "day": 1}, "R2")
rec("POST", "/releases", t.FEED, {"package": "libz", "version": "1.10.0", "day": 2}, "R3")
rec("POST", "/releases", t.FEED, {"package": "libz", "version": "1.2.0", "day": 2}, "R4")  # 409 refusal
rec("POST", "/advisories", t.FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 100, "day": 2}, "AD1")
rec("POST", "/deployments/d1/scans", t.SCAN, {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, "S1")
rec("POST", "/deployments/d3/scans", t.SCAN, {"day": 3, "packages": [{"package": "libz", "version": "1.2.0"}]}, "S2")
rec("POST", "/advisories/A1/exploited", t.FEED, {"day": 4}, "EX1")
rec("POST", "/deployments/d2/changes", t.OPS, {"day": 5, "criticality": 4}, "C1")
rec("POST", "/tokens", t.OPS, {"team_id": "t1", "token": "rot-t1", "day": 5}, "TK1")
rec("POST", "/plans", t.OPS, {"day": 7, "slots": 3}, "P1")
rec("POST", "/releases", t.FEED, {"package": "libz", "version": "1.3.0", "day": 6}, "R5")  # stale refusal
state = {k: t._call("GET", p, tok)[1] for k, p, tok in [
    ("summary", "/summary", t.OPS), ("exposures", "/exposures", t.OPS), ("d1", "/deployments/d1", t.OPS),
    ("d2", "/deployments/d2", t.OPS), ("d3", "/deployments/d3", t.OPS), ("adv", "/advisories/A1", t.OPS),
    ("team_d1", "/deployments/d1", "rot-t1")]}
s, doc = t._call("GET", "/_test/export", key=None)
assert s == 200
json.dump({"export": doc, "replays": reps, "state": state, "tokens": {"feed": t.FEED, "scanner": t.SCAN, "ops": t.OPS,
           "t1_old": t.T1, "t1": "rot-t1", "t2": t.T2}},
          open(os.path.join(os.path.dirname(__file__), "stage1_export.json"), "w"), indent=1, sort_keys=True)
print("ok", len(reps), "responses")
