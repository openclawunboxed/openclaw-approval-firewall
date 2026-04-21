phase 1

start with a dedicated test agent and a dedicated approvals file.
do not change your main agent first.

phase 2

set host exec to allowlist and ask to on-miss.
keep askfallback at deny.
keep autoallowskills at false.

phase 3

turn on strict inline eval.
if you rely on python -c or node -e, keep them approval-only.

phase 4

populate allowlists with actual binaries you want, not shells, not interpreters, not wrappers.
good: /usr/bin/rg
bad: /bin/zsh
worse: /usr/bin/python3

phase 5

run inspect-approvals against the live file.
review every critical and high finding.
exit code should be 0 before you continue.

phase 6

run verify-firewall-setup against the live approvals file and the exec config you merged.
fix every critical failure before you keep tuning.
exit code should be 0 before you continue.

phase 7

compare before and after approval state with the diff script after each permission-tuning session.

phase 8

only after that should you widen node access, skill auto-allow, or browser control.

roll back plan

1. restore the last known-good approvals file
2. set defaults back to deny and on-miss
3. restart the gateway
4. verify prompts return for non-allowlisted commands
5. rerun inspect and verify before reintroducing any trust
