# Mukesh Dark Factory — Exposure

Entry for the Starfield Labs Dark Factory Hackathon, track **exposure**.

- **Team:** Mukesh Dark Factory (Mukesh Agrawal, `@mukeshkbj`)
- **Track:** exposure
- **Stages reached:** 4 of 4 implemented and accepted by the band's reviewer, from one dispatch, 28 min 52 s from dispatch to final report

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, design choices, setup, costs, failure handling, what failed |
| `mandates/` | One generic mandate per seat: `lead.md`, `builder.md`, `tester.md`, `reviewer.md` |
| `room.json` | The full Band room of the submitted run, downloaded unchanged |
| `usage.json` | Token usage of the seats, from `harness usage` |
| `stage-1/` … `stage-4/` | One complete service per stage, each with its own `Dockerfile`, `RUN.md`, source and `tests/` |

Each stage folder builds and runs on its own; see its `RUN.md`. Stage `N` was copied from stage `N-1` and extended. `git log -- stage-N/` shows the service commits for each stage, plus a few test-only commits that landed after the next spec was opened (listed in `FACTORY.md` under Known deviations).
