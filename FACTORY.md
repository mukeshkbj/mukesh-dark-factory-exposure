# FACTORY

A four-seat band in Band Desktop: a lead that plans and routes work, a builder that writes the service, a tester that writes acceptance tests from the spec, and a reviewer that decides. All four seats run Claude Code on `claude-sonnet-5-5` through a Claude subscription. The mandates in `mandates/` are generic: they name no track, endpoint or field.

## Result

| | |
|---|---|
| Stages reached | 4 of 4 implemented and accepted by the reviewer (official scores unknown until judging) |
| Elapsed time | 28 min 52 s from dispatch (12:47:56 UTC) to the lead's final report (13:16:48 UTC), 20 Dec 2026. In `room.json`, seat events run from 12:45:57 (seats joining) to 13:17:53 UTC, about 32 minutes. |
| Human input | One dispatch message naming the four spec files. Nothing after it. |
| Shipped checks | Operator re-ran `harness run` after the run on the final revision: stages 1–4 pass in host mode and in isolated mode (logs kept; two host runs were repeated after a Docker Desktop port-forward error before any test ran) |
| Commits | 15 seat commits; 2 operator commits (setup: mandates and `.gitignore`; packaging: `usage.json`, docs, `room.json`). No operator commit touches `stage-N/`. |
| Room | `exposure-run`, owned by `@lead`, with the other 3 seats and the human account (which posted only the dispatch). `room.json`: 689 events, 45 text messages (lead 20, tester 11, reviewer 7, builder 6, human 1), 273 tool calls |

## Seats

| Seat | Owns | Never does |
|---|---|---|
| `@lead` | The plan, the handoffs, routing rejections, the stage reports | Writes product code or tests |
| `@builder` | The stage folder: source, Dockerfile, RUN.md, commits | Edits a finished stage folder |
| `@tester` | `stage-N/tests/`, written from the spec, not from the sample checks | Changes product code |
| `@reviewer` | The verdict on a named commit hash | Modifies the implementation |

The loop for each stage:

1. `@lead` opens the stage spec, writes a numbered plan, and hands off **in parallel**: the full spec text pasted into the message to `@builder` and to `@tester`. A handoff never points at an earlier message or a file.
2. `@builder` copies the previous stage folder, deletes any nested `.git`, extends the copy, runs the check, and posts the full commit hash to `@reviewer` and `@lead`.
3. `@tester` runs its spec-derived tests against that hash and posts one result message.
4. `@reviewer` checks out the exact hash, builds from a clean container, runs the check (isolated mode when it exists), runs or confirms the tester suite, and reads the diff against the spec. It posts one verdict with evidence.
5. On a rejection, `@lead` routes the exact failure to `@builder`. On acceptance, `@lead` posts the stage report and opens the next spec in the same turn.

Tester results inform the verdict but never gate it, so a slow tester cannot stall a stage.

## How the factory catches bad work

- **Independent review on a named hash.** The reviewer rebuilds from a clean container and runs the check itself. In the submitted run it rejected stage 1 (`bc26417`): the service returned 500 on wrongly typed input and leaked an extra field in a response. The builder fixed it in `d2a89da`, and the reviewer accepted that.
- **Spec, not tests.** The reviewer rejects code special-cased to sample checks. The builder fixes the implementation, never the test. The tester may change a test only when it can quote the spec line that shows the test was wrong.
- **Post-acceptance correction.** After the stage-4 report, the builder found a missing event type and pushed `c298fbd`. The reviewer re-ran its checks and re-accepted, and the lead posted a corrected report.
- **Bounded failure.** A command that hangs or fails the same way twice is reported as a blocker with evidence instead of retried. If the band cannot proceed, the lead records the blocker as the stage outcome. No seat asks the human anything.

## Setup (to stand it up yourself)

1. Band Desktop with four agents (handles `lead`, `builder`, `tester`, `reviewer`), transport Claude Code, model `claude-sonnet-5-5`, subscription auth:
   ```
   band runtime template set --as <you>/<seat> --transport claude-code-cli \
     --runtime-model claude-sonnet-5-5 --runtime-auth subscription --apply-and-restart
   ```
   Link each mandate as the seat's live instruction file (`--instructions-file mandates/<seat>.md`).
2. **Isolate the seats from your personal Claude setup.** A global `CLAUDE.md` or a skill a seat loads counts as part of its mandate. We ran the Band daemon with `CLAUDE_CONFIG_DIR` pointing at a dedicated folder holding only a `settings.json` (no hooks, plugins or MCP servers), the subscription login, and an empty file named `skills` that blocks account skill sync. We also set `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1` and `CLAUDE_CODE_DISABLE_ADVISOR_TOOL=1`; the latter stops Claude Code from calling a second, larger model.
3. Create the room with the lead as owner, add the other three seats and the human account, then post one dispatch naming the stage spec files (the guide's example lead prompt, with paths filled in).
4. Operator scripts (outside the room, never posting in it):
   - **Preflight** refuses to dispatch unless: no API key is in the daemon or seat environment, the seat config folder has no `CLAUDE.md` or skills, every seat runs the expected transport and model, all four seat workers are running, no inbox holds items from other rooms, Docker is running, the result repo is clean, and the workspace holds no practice repos.
   - **Watchdog** stops the seats when the lead's final report is 3 minutes old, at 600 room messages, on a loop (more than 30 messages in 10 minutes with no commit), after 30 idle minutes, or at a wall-clock cap. In the submitted run it stopped the band 3 minutes after the final report.

## Measured cost and time

| | Submitted run |
|---|---|
| Wall clock | 28 min 52 s |
| Model | `claude-sonnet-5-5` only, 4 sessions |
| Tokens (`usage.json`) | 784 input, 859,358 cache write, 42,844,400 cache read, 417,585 output |
| Spend | Covered by a flat Claude subscription; no per-token bill. `usage.json` lets judges price the tokens. |
| Machine | Windows 11, i9-13900K, 64 GB RAM, Docker Desktop, WSL Ubuntu for the harness |

Cache reads dominate: every turn re-sends the seat's context. Fewer, fuller messages per stage cost less than many short ones, which is why the mandates forbid acknowledgement chatter.

## What we tried that failed

| Attempt | What happened | What we changed |
|---|---|---|
| OpenCode seats on hosted open models (Nebius: Kimi-K3.1-Pro, GLM-5.4, DeepSeek-V4-Pro, gpt-oss-120b) | Practice runs reached stage 4, but Kimi looped on empty tool calls as lead, and gpt-oss errored and hung as tester. In rehearsal 2, Band's no-reply tool failed hundreds of times with `message_id is not the inbound message of this turn`. Each seat posted a substitute message, which woke the others, and the band looped on acknowledgements after the work ended. About $155 of model credit went on practice runs, a large part of it on that loop. | Added the "Room discipline" rules (end the turn silently on acknowledgements even if no-reply fails, never post about not replying, English only, no repeats), the lead's final-report rule, and the watchdog. Reported the defect to Band. |
| OpenCode seats on local models via Ollama (`qwen3.5:9b`, `qwen3-coder:30b` on an RTX 4070 Ti 12 GB) | Free, and tool calls worked, but no teamwork: the lead did the work alone or only narrated, the builder claimed stages it had not built, the reviewer invented tools and ran no checks. Both runs stalled in stage 1. | Dropped local models for this factory. Kept the preflight check that the model server runs with a 32k context; the first local run failed because the daemon started without it. |
| Claude Code seats on the subscription | Toy run: 4 stages in under 4 minutes, all checks green. Submitted run: 4 stages in 29 minutes. | Kept. |

## Known deviations (disclosed)

- The tester commits its tests inside each stage folder. Two test-only commits landed just after the next spec was opened: stage-2 tests (`95219f0`, 13:01:29) after `stage-3.md` opened at 13:00:38, and stage-3 tests (`c944ce1`, 13:07:13) after `stage-4.md` opened at 13:06:46. No service code changed in those folders. `c944ce1` also copied the stage-1 and stage-2 test suites into `stage-3/tests/`.
- `stage-4/` changed after its first acceptance (`f1cd54a` → `c298fbd`, re-accepted by the reviewer at 13:17:30). The tester then committed a stage-4 test fix (`154e893`, 13:17:11), 23 seconds after the lead's first final report; it changes test files only.
- The tester's results do not gate acceptance (a deliberate choice so a slow tester cannot stall a stage). The cost of that choice is visible above: test commits can land after the reviewer has accepted a stage.
- Band passes per-seat environment variables by name only, so seats could not get their own Git identity. All seat commits show the repository identity "Band seats"; the room log shows which seat made each commit.
- The reviewer posted one stray one-word message ("placeholder") at 13:00:23.
- Before dispatch, the operator woke each seat's worker through an older practice room (no message posted there) because `band chat new` needs a running owner worker.

## Known limitations of the delivered service

An independent pre-submission review (a different model family, read-only) found these. Stage code is left exactly as the band wrote it; they are disclosed here instead of fixed.

- **Planning strategy.** Stages 1–2 follow the spec's published starting policy closely; stages 3–4 add a bounded search. Expect little improvement over the baseline policy in the exposure score.
- **Plan completeness (stages 3–4).** The dependency search stops at six packages, 60,000 attempts or 0.6 s. A seven-package dependency chain with enough slots returned a plan with no upgrades. Because the search is time-bounded, replaying stored requests on a slower machine could in principle produce a different plan.
- **Latency.** Locally, planning at the spec's upper volumes took 1.8–2.1 s, above the one-second budget.
- **Stage 4 historical reads.** After importing a stage-3 export, `as_of` reads below the imported day are rejected with 422 together with `known`; the reviewer reads the spec as restricting only scans and `known`.
- **Stage 4 `known` reads.** Late scans make `known` views rebuild the event prefix; at the spec's held-back volumes this can exceed the one-second read budget.
- **Import validation.** All stages accept some exports that could not have been produced by a real run (for example a release attributed to the scanner role).
- **Validation order.** Stages 2–4 return 404 for an unknown deployment named in a request body before validating the rest of the body.
- **Token creation.** A feed or scanner token request that also names a known team succeeds and ignores the team; the spec's wording suggests 422.
- **Dashboard.** It meets the required elements but is plain: no viewport meta tag, no column headings or deployment and advisory ids in rows, no loading or empty state, any network error is shown as an invalid token, and Refresh can show the fleet before Open succeeds.

## Workspace layout and prerequisites

```
<WORKSPACE>/
  starfield-buildathon-2026/   kickoff checkout (specs, harness)
  band-work/result/            the result repository (only this under band-work during the run)
```

Python 3.12 for the harness (we ran it in WSL Ubuntu), Git, Docker Desktop running, Band Desktop with the four seats, a Claude subscription. Seats need read access to the kickoff checkout and write access to the result repository, Docker and the harness. The reviewer verifies with:

```
harness run --track <track> --repo <result repo> --stage N --mode isolated --out <new dir>
```

Recovery: a seat that fails the same way twice reports a blocker instead of retrying; the lead reassigns work from a silent seat; the watchdog stops everything on a loop, after 30 idle minutes, at 600 messages, or after 6 hours.
