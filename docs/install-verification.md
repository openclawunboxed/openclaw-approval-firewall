install verification

this repo gets better when you treat verification like part of the install, not a cleanup chore.

verify the gateway baseline

step 1: check the approvals file manually

open ~/.openclaw/exec-approvals.json in a text editor. look for these values.

1. defaults.security should say "deny"
2. defaults.ask should say "on-miss"
3. defaults.askFallback should say "deny"
4. inside agents, your main agent's security should say "allowlist"
5. that same agent's ask should say "on-miss"
6. that same agent's askFallback should say "deny"

if any of those values are wrong, edit the file, save it, and restart openclaw.

what a clean baseline looks like

1. the allowlist is empty or contains only narrow tools like rg and jq
2. no shell binary (zsh, bash, sh) appears anywhere in the allowlist
3. no interpreter (python3, node, ruby) appears in the allowlist
4. autoAllowSkills is false

step 2: run the inspector

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

open approval-report.md. on a fresh baseline you should see zero critical findings and zero high findings.

if the inspector finds problems, here is how to fix each one.

interpreter_allowlisted: open the approvals file, find the allowlist entry with the flagged pattern, delete the whole entry, save, restart openclaw.

shell_binary_path: same fix. find the entry with a path like /bin/zsh or /bin/bash and delete it.

defaults_yolo: change defaults.security from "full" to "deny" and defaults.ask from "off" to "on-miss".

askfallback_full: change askFallback from "full" to "deny" wherever it appears.

auto_allow_skills: change autoAllowSkills from true to false.

inline_eval_seen: remove the allowlist entry that triggered it. the last-used-command field will show something like python3 -c.

shell_wrapped_command: check whether the pattern field points to a shell wrapper instead of the actual tool. if it does, remove the entry.

after any fix, rerun the inspector to confirm the finding is gone.

step 3: run the verifier

   node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 --out firewall-verification.md

open firewall-verification.md. every check should show "pass" in the severity column.

if any check shows a failure, the message column tells you what to fix. apply the fix, save, restart openclaw, and rerun.

verify the node baseline

repeat the inspector and verifier on the node host, not only on the gateway host.

what a clean node looks like

1. the node has its own exec-approvals.json file, separate from the gateway
2. tools like ffprobe appear only on the node where they belong
3. the node file did not accidentally inherit gateway-side trust

verify against the test fixtures

the repo ships with fixture files that let you test the scripts without touching your real config.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.risky-shell.json

expected: critical findings for shell binary and interpreter. exit code 2.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.risky-interpreter.json

expected: critical findings for python3 as interpreter and inline eval. exit code 2.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.risky-windows.json

expected: critical findings for powershell.exe and pwsh.exe. exit code 2.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.skill-creep.json

expected: findings for autoAllowSkills and askFallback full.

   node scripts/diff-approvals.mjs --before fixtures/approvals.node-drift.before.json --after fixtures/approvals.node-drift.after.json

expected: one added entry for python3, flagged as critical. exit code 2.

verify after every real change

after you trust a new binary in production, rerun both scripts.

what to check

1. only the intended binary changed
2. no wrapper path appeared instead of the tool you meant
3. askfallback stayed deny
4. strict inline eval stayed true
5. autoAllowSkills stayed false

red flags

1. /bin/sh, /bin/bash, /bin/zsh, cmd, pwsh, or powershell appears in the allowlist
2. python3 or node appears for a workflow that was supposed to trust one script
3. askfallback flips to full because the ui was annoying
4. gateway verification passes but the node host was never checked
5. one shared runtime is being used for personal work and client work
6. autoAllowSkills is true and you did not intentionally set it
