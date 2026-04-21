approval firewall is a starter repo for one narrow job.

help you tighten exec approvals before your openclaw agent gets real shell, browser, node, or workflow power.

what is included

1. strict baseline configs for gateway and node hosts
2. a policy audit script that flags yolo defaults, risky allowlists, inline eval, and broad patterns
3. verification script that checks whether the live setup still matches the firewall model
4. diff tool to compare approval state before and after a rollout
5. command risk scorer for review queues
6. allowlist doc exporter for reviewable markdown snapshots
7. fixtures for safe, risky-shell, risky-interpreter, risky-windows, skill-creep, multi-agent, and node-drift scenarios
8. 44 test assertions covering every script and every fixture
9. environment examples with a beginner walkthrough and a service-builder runbook
10. how-to-fix guidance for every finding type the inspector can flag

what is not included

1. a magical classifier that always understands user intent
2. a full replacement for sandboxing
3. a claim that one shared gateway becomes safe for adversarial users
4. a full ui

that boundary matters.

repo layout

   configs/                  3 files: gateway baseline, node baseline, exec starter config
   docs/                     6 files: rollout plan, operator playbook, edge cases,
                             install verification, service-builder runbook, repo tour
   examples/                 5 files: beginner walkthrough, mac local, linux vps,
                             wsl gateway, multi-agent
   fixtures/                 8 files: safe, risky-shell, risky-interpreter, risky-windows,
                             skill-creep, multi-agent, node-drift before, node-drift after
   scripts/                  6 files: common lib, inspector, verifier, diff, scorer, doc generator
   tests/                    1 file: 44 assertions across all scripts and fixtures
