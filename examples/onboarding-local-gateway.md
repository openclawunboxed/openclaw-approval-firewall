getting started (beginner walkthrough)

this walkthrough assumes you have openclaw running and node.js installed. if you are not sure about node, open your terminal and type: node --version. if you see a version number like v22.0.0, you are good. if you see "command not found," install node from https://nodejs.org first.

step 1: back up what you have now

before changing anything, save a copy of your current approval file. if something goes wrong, you can restore it.

   cp ~/.openclaw/exec-approvals.json ~/.openclaw/exec-approvals.backup.json

if that file does not exist yet, skip this step. it means openclaw has not created one.

step 2: clone this repo

   git clone <your-repo-url>
   cd openclaw-approval-firewall

step 3: apply the strict baseline

this copies the hardened approval file from this repo into the location openclaw reads from.

   cp configs/exec-approvals.gateway.strict.json ~/.openclaw/exec-approvals.json

what this does: it sets your agent to allowlist mode (only approved programs can run), turns on prompting for anything not on the list, and blocks actions when the approval popup cannot reach you.

step 4: restart openclaw

close and reopen openclaw so it reads the new file.

step 5: run the inspector

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

this reads your approval file and checks it for problems. it creates a report called approval-report.md in the repo folder.

open that file. on a fresh baseline, it should say:

   critical: 0
   high: 0
   medium: 0
   total: 0

if you see any findings, read the "how to fix common findings" section in the readme.

step 6: run the verifier

   node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 --out firewall-verification.md

this checks whether your approval file and exec config both match the firewall model. open firewall-verification.md. you should see all rows showing "pass" in the severity column.

step 7: trust your first tool

now you have a locked-down baseline. the agent will prompt you for every new command.

pick one tool you use often. for example, rg (ripgrep) for searching files. open ~/.openclaw/exec-approvals.json in a text editor. find the "allowlist" array inside the "main" agent. add an entry like this:

   {
     "id": "my-first-tool",
     "pattern": "/usr/bin/rg"
   }

save the file. restart openclaw. the agent will now run rg without prompting. everything else still requires approval.

step 8: verify the change

   node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json --out approval-report.md

open the report. confirm the only thing in the allowlist is the tool you just added. no shells. no interpreters. no surprises.

if something went wrong

restore your backup:

   cp ~/.openclaw/exec-approvals.backup.json ~/.openclaw/exec-approvals.json

restart openclaw. you are back to where you started.
