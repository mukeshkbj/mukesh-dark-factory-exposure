# Exposure service (stage 1)

Build and start (stdlib-only Python, no dependencies):

    docker build -t exposure-s1 .
    docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s1

Health: `GET /health`. State is an fsync'd append-only log in `/data/state.log`
(survives `kill -9` and container restarts).
