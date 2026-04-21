what i would do in real life

personal box

1. dedicated gateway user
2. allowlist plus on-miss
3. askFallback deny
4. strict inline eval on
5. safe bins only for stdin filters
6. browser in a separate profile
7. sandbox when the task gets weird
8. autoAllowSkills off

company-scoped shared agent

1. dedicated vm or container host
2. dedicated business identities only
3. separate gateway from your personal runtime
4. no personal browser profiles
5. separate node approvals from gateway approvals
6. allowlist narrow binaries only
7. keep destructive tools approval-only
8. autoAllowSkills off unless you have a documented reason

client-facing managed stack

1. each client gets its own gateway
2. dedicated os user or host, not shared across clients
3. isolated credentials
4. isolated browser profile
5. approval file checked into a private config repo
6. diff approvals after every incident or tuning session
7. never use full plus off as the long-term default
8. run the verifier on both gateway and node after every change
