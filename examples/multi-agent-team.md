example team flow

agent: research
read-heavy tools only
safe bins okay
no shell wrappers allowlisted

agent: media
node allowlist for ffprobe and ffmpeg only
destructive file writes still require approval

agent: deploy
sandbox first
gateway host exec denied
manual approvals required for any cloud mutation

this is not elegant.
it is safer.

test this layout

run the inspector against fixtures/approvals.multi-agent.json to confirm all three agents pass clean.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.multi-agent.json

the verifier also checks all agents now, not just main.

   node scripts/verify-firewall-setup.mjs --approvals fixtures/approvals.multi-agent.json --exec-config configs/openclaw.exec.strict.json5
