openclaw approval firewall

this repo exists for one reason.

to stop approval review from turning into fake safety.

manual prompts wear out.
full plus off ages badly.
one sloppy allow always can quietly trust the wrong thing.

this repo gives you a stricter baseline for exec approvals in openclaw, plus a verification path you can run before you widen trust.

prerequisites

you need three things before you start.

1. openclaw installed and running on your machine
2. node.js version 18 or higher (check with: node --version)
3. a terminal (terminal.app on mac, any terminal on linux, windows terminal or powershell on windows)

no npm install needed. there are zero dependencies. if node runs, the repo runs.

key terms

if you are new to openclaw, here is what the important words mean.

gateway: the host machine where openclaw runs. this is your laptop, your vps, or your container.

node: a remote machine the gateway sends commands to. not node.js. think of it as a second computer your gateway controls.

allowlist: the list of specific programs your agent is allowed to run without asking you first. /usr/bin/rg is narrow and safe. /bin/zsh is wide and dangerous.

askfallback: what happens when the approval popup cannot reach you. "deny" means block the action. "full" means allow it silently. you want deny.

strict inline eval: a setting that forces approval for commands like python3 -c or node -e where code runs directly inside an interpreter instead of from a saved file.

safe bins: simple read-only tools like wc, head, and tail that openclaw can run without asking. these should stay boring and never include shells or interpreters.

where openclaw stores its config

openclaw keeps its approval state in a json file on your machine.

on mac and linux the default path is:

   ~/.openclaw/exec-approvals.json

on windows the default path is:

   %USERPROFILE%\.openclaw\exec-approvals.json

the exec config that controls tool behavior lives in your openclaw project or global config. the exact location depends on how you set up openclaw. if you are not sure where it is, run openclaw and check its startup output.

what you get

1. strict gateway and node approval baselines
2. hardened exec starter config with inline eval blocking on
3. an inspector that flags yolo defaults, shell wrappers, interpreters, wide patterns, and risky fallbacks
4. before-and-after diff tool for approval state comparison
5. command risk scorer for review queues
6. verification script that checks whether your live setup still matches the firewall model
7. environment playbooks for mac local, linux vps, and wsl gateway to windows node
8. client runtime runbook for service builders
9. fixtures and tests so you can extend the repo without guessing

what this repo is trying to prevent

1. trusting /bin/zsh, bash, sh, cmd, pwsh, or powershell because one harmless command ran through a wrapper
2. trusting python3 or node as if that means one script instead of the whole interpreter
3. letting a missing approval ui silently widen trust because askfallback is full
4. treating gateway approval state and node approval state as the same thing
5. confusing session separation with host authorization
6. letting autoAllowSkills quietly bypass explicit review
7. copying one personal baseline into client work without separating the runtime

what this repo does not do

1. sandboxing is a separate concern and this repo does not replace it
2. one shared gateway will never become safe hostile multi-tenant isolation no matter how many scripts you run
3. command strings are scored heuristically, not understood semantically
4. when trust boundaries differ, separate gateways or separate os users are still the answer

quick start

clone the repo and open a terminal in the repo folder. then follow these steps.

step 1: back up your current approval state

   cp ~/.openclaw/exec-approvals.json ~/.openclaw/exec-approvals.backup.json

step 2: apply the strict approval baseline

this replaces your approval file with the hardened starting point from this repo.

   cp configs/exec-approvals.gateway.strict.json ~/.openclaw/exec-approvals.json

step 3: restart openclaw so the new baseline takes effect

step 4: run the inspector to confirm the baseline is clean

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

open approval-report.md. you should see zero critical and zero high findings on a fresh baseline. if the terminal prints the report and exits without an error, you are good. if you see an error message, the exit code is 2, which means critical findings were found.

step 5: run the verifier to cross-check your approval file against the exec config

   node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 --out firewall-verification.md

open firewall-verification.md. you should see all checks passing. if any check fails, the file tells you which one and why.

step 6: trust your first real binary

do not trust ten things at once. pick one tool you actually use, like rg or jq. open ~/.openclaw/exec-approvals.json, find the allowlist array for your agent, and add an entry for that tool. restart openclaw. rerun the inspector to confirm nothing unexpected appeared.

how to fix common findings

if the inspector flags something, here is what to do.

interpreter_allowlisted or shell_binary_path: open ~/.openclaw/exec-approvals.json. find the allowlist entry with the flagged pattern (like /bin/zsh or /usr/bin/python3). delete that entire entry from the allowlist array. save the file. restart openclaw.

defaults_yolo: your defaults block has security set to full and ask set to off. change security to deny and ask to on-miss. save and restart.

askfallback_full: find the askFallback field (in defaults, or inside your agent block, or both) and change it from full to deny. save and restart.

auto_allow_skills: find autoAllowSkills and change it from true to false. save and restart.

inline_eval_seen: the inspector found a command like python3 -c or node -e in the last-used-command field of an allowlist entry. remove that entry from the allowlist so inline eval goes back to requiring approval.

shell_wrapped_command: the last-used-command for an allowlist entry contains shell control characters like pipes or semicolons. check whether the pattern field points to a shell wrapper like /bin/zsh instead of the tool you intended. if it does, remove the entry.

wide_wildcard: the pattern field contains ** or ends with /*. narrow it to the specific binary path you need.

after fixing any finding, rerun the inspector to confirm the fix worked.

commands

inspect live approval state

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

verify the live setup against the firewall baseline

   node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 --out firewall-verification.md

compare approval state before and after a tuning session

   node scripts/diff-approvals.mjs --before approvals.before.json --after approvals.after.json --out approval-diff.md

score one command before you trust it

   node scripts/score-command-risk.mjs --command "python3 -c 'import os; os.system(\"rm -rf /\")'"

export the current allowlist as reviewable markdown

   node scripts/generate-allowlist-doc.mjs --input ~/.openclaw/exec-approvals.json --out allowlist-review.md

exit codes

all scripts exit 0 on success and exit 2 when critical findings or failures are present. this means they work in ci pipelines. a non-zero exit fails the build.

what good looks like

after you apply the gateway baseline

1. defaults in ~/.openclaw/exec-approvals.json read security deny, ask on-miss, askfallback deny
2. your main agent reads security allowlist, ask on-miss, askfallback deny
3. shells and interpreters are not in the allowlist
4. inspect-approvals reports zero critical findings on a fresh baseline

after you apply the node baseline

1. the node host has its own exec-approvals.json file
2. the gateway and node files are not identical by accident unless you intended that
3. a node-only binary like ffprobe shows up only on the node baseline
4. verify-firewall-setup reports pass on the node side too

after you tune trust for a real workflow

1. the diff report shows only the binaries you intended to trust
2. no new shell wrapper or interpreter appears in the allowlist
3. askfallback never changes to full unless you made a deliberate short-term exception
4. inline eval stays blocked or prompt-only in practice
5. autoAllowSkills stays false unless you changed it on purpose

repo layout

   configs/                        strict baselines and exec starter config
   docs/                           rollout plan, operator playbook, edge cases,
                                   install verification, service-builder runbook, repo tour
   examples/                       mac local, linux vps, wsl gateway to windows node,
                                   multi-agent team notes
   fixtures/                       safe and risky approval files for testing and extension
   scripts/                        inspect, diff, risk scoring, allowlist export, verification
   tests/                          44 assertions across inspector, scorer, diff, doc generator,
                                   verifier, and cli integration

best files to open first

if you are new: start with this readme, then docs/install-verification.md

if you run client setups: docs/service-builder-runbook.md

if you want the operating model: docs/operator-playbook.md

if you want to read the code: scripts/verify-firewall-setup.mjs

recommended workflow

1. start strict
2. trust actual binaries slowly
3. keep shells and interpreters out of durable trust
4. diff state after each tuning pass
5. split trust boundaries before you split hairs about prompts
