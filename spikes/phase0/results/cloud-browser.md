# Phase 0 results: cloud-browser

- Run on 2026-12-19; the P0-5 login control checks on 2026-12-20.

P0_2_CLOUD_SHOWN=false
P0_2_CLOUD_MODEL_SAW=false
- P0-2 cloud: notice not seen; no banner, system line or hook entry in the web UI, although the SessionStart hook ran (session-start.jsonl was written). The model answered NONE.
P0_CC_VERSION=2.1.353
P0_16_REMOTE_IN_HOOKS=true
P0_18_CLOUD_ENV=true
- P0-16/P0-18: the probe was uploaded as an account plugin at claude.ai/customize/plugins; its hooks logged pre-tool, session-start and stop records in the cloud VM, under the PHASE0_LOG_DIR set in the cloud environment's variables. summarize.py ran inside the cloud session.
- P0-5: 8250 bytes showed an error page: GitHub "Whoa there! Your request URL is too long.". 8188 was full; 9000 and 12000 also failed with an error, none showed a truncated body.
P0_5_LOGGED_IN_CEILING_BYTES=8188
P0_5_PREFILL_SURVIVES_LOGIN=true
- P0-5 login: decided from a control run. A 4000-byte URL pasted in a logged-out private window, then a password sign-in with the maintainer's account, opened the form with the full body (ending END-4000). The same sign-in through "Sign in with Google" returned a GitHub 500 page, with the 4000-byte URL carried as return_to. The second (non-collaborator) account, signed in first, also got the full 4000-byte prefill. The runbook's own step 9 (paste logged out, then sign in with the second account) showed an empty body, and a reload while signed in stayed empty; that run is unexplained (sign-in method not recorded; a restored empty draft is one untested possibility).
P0_14_LABELS_APPLIED=true
- P0-14: a non-collaborator account (the collaborators API returned 404) filed issue 1 through the throwaway repository's issue form; gh issue view and the issue sidebar both showed the template label phase0-p14. The repository was deleted afterwards.
