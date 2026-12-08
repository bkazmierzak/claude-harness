# Phase 0 results: spikes Claude runs alone (P0-23 Python half, P0-20, P0-25)

Recorded 2026-12-08 from the macOS sandbox at commit 265284e (plan-engine 0.3.2). Each flag line is
`FLAG=value`. The evidence note sits directly under it.

## P0-23: `ledger-cli.py hook pre-tool` on large Write payloads (Python half)

The bash fast-path half was measured earlier (Q52) and fixed in 0.3.2. These figures time only the Python
process the fast path hands off to.

P0_23_PY_HOST=macOS 27.2 (Darwin), arm64, CPython 3.10.14 (Anaconda), run as `python3 -I -S -X utf8 ledger-cli.py hook pre-tool`, the same flags fastpath.sh uses
P0_23_PY_METHOD=isolated temp HOME, CLAUDE_DIR and CLAUDE_PLAN_STATE_HOME under $TMPDIR; fresh git repo with a one-phase plan (allowed_paths src/) initialised and set to in_progress; Write to src/big.py; 1 warm-up and then 15 timed runs per size; wall-clock time around the subprocess, including interpreter start-up
- Payload content is 80-byte lines, so each KB adds about 13 JSON `\n` escapes, the same shape that hurt the bash half.
- Sanity check: with the plan active, an out-of-scope Write (README.md) returned rc=2 with the scope-lock message, so the timed runs went through the plan's scope evaluation. All timed in-scope runs returned rc=0 with empty stderr.
- Real ~/.claude/plan-state was not read or written.

Plan active (in-scope Write, rc=0). Each value is median/max over 15 runs, in ms:

P0_23_PY_1KB_MS=30.4/31.3
P0_23_PY_10KB_MS=30.3/30.6
P0_23_PY_25KB_MS=30.7/31.2
P0_23_PY_40KB_MS=30.5/31.3
P0_23_PY_200KB_MS=31.3/32.3

No plan registered (same payloads, same isolated home), for comparison:

P0_23_PY_NOPLAN_MS=1KB 26.6/27.4, 10KB 26.4/27.4, 25KB 26.9/27.5, 40KB 26.4/27.1, 200KB 27.4/28.5 (median/max)

Repeat with the temp home hardened by `bin/claude-harness harden` (host HMAC key present), plan active:

P0_23_PY_HARDENED_MS=1KB 31.4/32.0, 10KB 30.5/32.2, 25KB 30.8/32.7, 40KB 30.9/31.7, 200KB 31.9/32.5 (median/max)

P0_23_PY_VERDICT=PASS: flat in payload size (about 1 ms more at 200 KB than at 1 KB); an active plan adds about 4 ms over no plan; the worst case seen was 32.7 ms, about 0.2% of the 20 s hook timeout
- Not measured here: Python on Windows or WSL, other Python versions, and the end-to-end time under Claude Code (bash fast path plus Python together).

## P0-20: GitHub search, issue reads and rate limits without authentication

All calls went to api.github.com with no token, from the sandbox egress proxy, on 2026-12-08.

P0_20_UNAUTH_ISSUE_READ=yes
- `GET /repos/bkazmierzak/claude-harness/issues/9` returned 200 with the body, and `/issues/9/comments` returned 200 (2 comments). The repo has no plain issues yet (#1 to #11 are all PRs). The issues endpoint serves PRs too, so a real issue was not read, but the route and the access level are the same.

P0_20_SEARCH_16HEX=yes, indexed and found unauthenticated
- Method: issue search seeded with `span_id in:body is:issue`, then a standalone 16-hex token was taken from a public issue body and searched alone. `92c3792d0ed10000` returned total_count=1, and the hit was the source issue (open-telemetry/opentelemetry-collector-contrib#54077). A second token, `00000000000000aa`, also returned its source issue (jaegertracing/jaeger#10224, in a 119-hit result set). A placeholder-like token (`0123456789abcdef`) had 15,223 hits, so the source issue did not appear in the first page. Tokens must be random to be unique.

P0_20_SEARCH_32HEX=yes, indexed and found unauthenticated
- Seeded with `md5 mismatch in:body is:issue`. `b2e57f26f79bae82cc08a980ac0560e9` returned total_count=2, including the source issue (sittiev/discord_stereo#154). `d751713988987e9331980363e24189ce` returned total_count=125, including its source issue (openonion/connectonion#3575). The control `0123abcd4567ef890123abcd4567ef89` returned total_count=0.

P0_20_RATE_LIMIT_SEARCH=10/min unauthenticated (x-ratelimit-resource: search); the 11th call in a window returned 403 with x-ratelimit-remaining: 0
P0_20_RATE_LIMIT_CORE=60/hour unauthenticated (x-ratelimit-resource: core)
- Headers seen: x-ratelimit-limit, x-ratelimit-remaining, x-ratelimit-used, x-ratelimit-resource, x-ratelimit-reset. Core remaining went up between calls (46 then 55), so the sandbox proxy probably leaves from more than one IP. Per-IP budgets will look larger here than from one machine.
- The proxy cut off several large search responses (IncompleteRead). Using per_page=5 to 10 with retries worked. Every retry still counts against the 10/min search budget.

P0_20_CODE_SEARCH_UNAUTH=no; `GET /search/code` returned 401 "Requires authentication"

P0_20_INDEX_DELAY=NEEDS_USER: measuring it means creating an issue that carries a fresh token and then polling search, which needs an authenticated account
P0_20_API_ISSUE_BYPASSES_FORM=NEEDS_USER: creating an issue through the API needs a token. Test it from a non-collaborator account and from the maintainer account
P0_20_GHES=NEEDS_USER: needs `gh` and a GHES host
P0_20_PVR_PREFILL=NOT_DOCUMENTED; live test NEEDS_USER
- The docs.github.com article "Privately reporting a security vulnerability" (/en/code-security/how-tos/report-and-fix-vulnerabilities/report-a-vulnerability/privately-reporting-a-security-vulnerability, read 2026-12-08) mentions no URL query parameters, prefill or template.
P0_20_VULNERABILITY_REPORT_YML=NEEDS_USER: enable PVR on the repo, add `.github/VULNERABILITY_REPORT.yml`, and open the report form from a non-collaborator account

## P0-25: native egress firewall for GitHub-hosted runners

P0_25_FIREWALL=NOT_DOCUMENTED on docs.github.com as of 2026-12-08; no configuration key; Harden-Runner stays the mitigation
- Searched docs.github.com through its search API (dotcom and enterprise-cloud@latest) for "egress firewall", "egress", "runner egress allowlist", "egress control runner", "network firewall preview actions", "outbound network access GitHub-hosted runner" and "block outbound connections workflow". No page describes an egress firewall for Actions runners. The only "firewall" hits are the Copilot coding agent firewall (/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-the-firewall) and GitHub package firewall (/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/protecting-endpoints-with-package-firewall). The package firewall is a public-preview, enterprise-level registry proxy for npm package downloads, not a network egress control.
- Grepped for egress, firewall, outbound and allowed-endpoints/domains in: /en/actions/reference/workflows-and-actions/workflow-syntax (no workflow key), /en/actions/reference/security/secure-use (none), /en/actions/reference/runners/github-hosted-runners (only advice on IP and domain allowlists for your own firewalls), /en/actions/concepts/runners/github-hosted-runners, /en/actions/concepts/runners/private-networking (Azure VNet private networking, an org-level network injection rather than an egress allowlist), and /en/rest/actions/hosted-runners (none).
P0_25_OS_COVERAGE=UNDOCUMENTED on docs.github.com; secondary source says Linux only
- StepSecurity blog, 2026-10-28 (vendor-authored): "GitHub's current firewall preview supports GitHub-hosted Linux runners." That post gives no configuration syntax.
P0_25_DOCS_URL=https://docs.github.com/en/actions/reference/runners/github-hosted-runners (checked 2026-12-08; no egress firewall section)
