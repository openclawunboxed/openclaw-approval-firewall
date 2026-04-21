service-builder runbook

this is the part most people skip.

the trust problem is not only technical.
it is commercial.

if you sell or host openclaw for clients, permission drift turns into support debt, blame fights, and one ugly question.

who approved this.

one client runtime means one trust boundary

what i would isolate every time

1. separate gateway for each client
2. dedicated os user or host, not shared
3. isolated browser profile
4. its own approval file
5. unique credential set
6. private config repo checked into version control

what i would never mix

1. personal browser identity with a client runtime
2. a shared approval file across clients
3. a shared gateway where session labels pretend to be authorization
4. a convenience interpreter trust grant copied from a dev box into a client box

first client rollout

1. start with configs/exec-approvals.gateway.strict.json as the gateway baseline
2. apply configs/exec-approvals.node.strict.json if the runtime uses node commands
3. keep destructive tools approval-only until the client has seen the review flow work
4. export the allowlist to markdown after each tuning pass
5. store the export and diff in the client config repo
6. open one issue for every trust change

what success looks like

1. each trusted binary belongs to a named workflow
2. each trust change has a date and a reason
3. clients have separate approval histories
4. the client runtime never needs your personal identities to work

incident drill

if a client asks why something ran without a prompt

1. diff the current approval file against the last known good file
2. export the current allowlist to markdown
3. look for wrapper paths, interpreters, or askfallback changes first
4. roll back the approval file before you argue about prompts
5. rerun verification on both the gateway and the node

good paid service uses for this repo

1. hardening audit before launch
2. approval review as part of managed install
3. monthly trust drift audit
4. incident response retainer
5. client-specific approval baseline pack
