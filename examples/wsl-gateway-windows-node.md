wsl gateway to windows node

this is the sharpest environment in the repo.

who this path fits

1. gateway runs in wsl2
2. node runs on windows
3. you need node-host commands on windows but want the gateway on linux side

steps

1. apply configs/exec-approvals.gateway.strict.json inside wsl
2. apply configs/exec-approvals.node.strict.json on the windows node side
3. do not assume the gateway file covers the node
4. test one harmless node command first
5. rerun the inspector and verifier on both sides

what good looks like

1. both hosts have their own approvals files
2. the harmless node command still prompts on first use if not allowlisted
3. windows-only tools are trusted only on the windows node side
4. your workdir path is valid for the node host you targeted
5. the inspector catches powershell.exe and pwsh.exe as interpreters on the windows side

known sharp edge

openclaw has an open issue for wsl2 gateway to windows node path validation. if the gateway validates cwd on linux for a windows node path, the node can reject the command with an approval or canonical cwd error. treat path mapping as part of approval setup, not as a separate cleanup step.

test this path with the fixture

run the inspector against fixtures/approvals.risky-windows.json to confirm powershell and pwsh detection works on your host.

   node scripts/inspect-approvals.mjs --input fixtures/approvals.risky-windows.json --out approval-report.md
