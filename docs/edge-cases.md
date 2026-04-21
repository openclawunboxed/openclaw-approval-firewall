edge cases this repo is designed to force you to think about

shell wrappers

if the agent runs commands through /bin/sh -lc or /bin/zsh -lc, one careless allow-always can silently widen trust far beyond one command.

interpreter drift

approving python3 once is not approving one script. it is approving whatever that interpreter gets pointed at later unless you keep approval in the loop.

inline eval

python -c, node -e, ruby -e, ruby -E, powershell -c, pwsh -c, and other command strings. these should stay approval-only in most real setups.

node drift

gateway and node approvals are not the same thing. remote node updates should be applied to the node, not only the gateway.

cross-platform cwd mismatch

a linux gateway pointing at a windows node can fail approval resolution if workdir assumptions do not line up.

windows binary matching

powershell.exe and pwsh.exe are interpreters just like python3. the inspector catches them on both linux and windows hosts.

missing approval ui

askFallback full means a missing ui becomes a silent allow. askFallback deny means missing ui becomes a blocked action.

skill convenience creep

autoAllowSkills is convenient inside one trusted operator boundary. it is a bad default when you want explicit review. the verifier now checks this on all agents.

shared agent fantasy

session separation helps privacy. it does not turn one agent into a safe multi-tenant shell broker.

multi-agent trust scope

each agent in a multi-agent setup should have its own allowlist scope. the inspector and verifier check all agents, not just main.
