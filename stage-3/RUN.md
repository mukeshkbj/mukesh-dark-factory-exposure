# Exposure service (stage 3)

Build and start (stdlib-only Python, no dependencies):

    docker build -t exposure-s3 .
    docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s3

Health: `GET /health`. State is an fsync'd append-only log in `/data/state.log`
(survives `kill -9` and container restarts).

`POST /tokens` bodies accepted: `{"team_id","token","day"}` (team; optional `"role":"team"`),
`{"role":"feed"|"scanner","token","day"}`, `{"feed":true,...}`, `{"scanner":true,...}`
(`team_id` optional for feed/scanner, must be a known team if present). Exactly one of
role/feed/scanner; unknown fields are 422. Answer: `{"token":{"team_id":<id|null>,"day":N}}`.
