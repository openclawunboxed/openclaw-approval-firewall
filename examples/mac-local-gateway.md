mac local gateway example

who this path fits

1. solo operator
2. local-first builder
3. one trusted runtime on one mac

steps

1. merge configs/openclaw.exec.strict.json5 into your openclaw config
2. copy configs/exec-approvals.gateway.strict.json to ~/.openclaw/exec-approvals.json
3. restart openclaw
4. run the inspector

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

5. run the verifier

   node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 --out firewall-verification.md

6. trust only the next binary you need
7. rerun both scripts

what good looks like

1. the gateway prompts only on misses
2. grep style tools work when allowlisted
3. inline eval still needs approval
4. the browser runtime stays in a separate profile
5. both scripts exit 0
