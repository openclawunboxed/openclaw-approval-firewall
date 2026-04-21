linux vps gateway example

who this path fits

1. always-on personal assistant on a vps
2. one business-scoped shared runtime inside one trust boundary
3. service builder staging box

steps

1. apply the strict gateway baseline on the vps host
2. keep browser access off until approval inspection is clean
3. run the inspector and verifier on the vps after each config change
4. export the allowlist to markdown after every tuning pass

   node scripts/generate-allowlist-doc.mjs --input ~/.openclaw/exec-approvals.json --out allowlist-review.md

5. if the runtime later gains client data, split it into a separate gateway instead of widening the same box

what good looks like

1. the approval file stays small and explainable
2. allowlist growth is slow
3. no shell wrapper or interpreter lands in durable trust
4. askfallback deny blocks action if the approval path is unavailable
5. both scripts exit 0 after every change
