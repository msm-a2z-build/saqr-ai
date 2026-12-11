"""Phase 09 — Exploit chaining and independent verification.

The register's single findings become chains, and every claimed finding faces
an independent verifier's questions: reproduce, minimize, state impact, hunt
the false positive. The chain's honesty lives here as much as in Phase 04's
oracles — a finding that cannot survive this phase does not go in the report.
"""
from base import PHASE, Seq

s = Seq(9, "CHAIN")

CHAIN = [
    s("Rank the register's findings for chaining potential",
      """From every register so far, rank findings by chaining potential: an
SSRF that reaches internal services, a leak that yields ids for an IDOR, an
account gate whose bypass yields privilege. The ranked list is the chain
plan — each chain names its steps before any runs.""",
      flags={}),
    s("Build the leak-to-Access chains first",
      """For each information leak (ids, tokens, internal hosts), record the
chain: leak source → consumed privilege (IDOR probe, admin reach, origin
access). Run the chain's steps in order with both steps' evidence recorded.""",
      flags={}),
    s("Build the auth-bypass chains",
      """For each auth weakness (enumeration, token issues, OTP gaps), record
the chain to a real account effect, run its steps, and record the end-to-end
evidence. A chain's proof is its final state change, not its first step.""",
      flags={"auth": True}),
    s("Build the SSRF-to-internal chains",
      """Where SSRF is proven, record the chain: fetch surface → internal
reach (per the permission boundaries), and stop at evidence, not at
exfiltration. The chain's impact statement cites the internal surface
reached.""",
      flags={"webhook": True}),
    s("Build the injection-to-data chains",
      """For each injection with extraction, record what data the extraction
yielded and what privilege that data unlocks, with the full request/response
trail. Extraction-to-account chains name their end state.""",
      flags={"params": True}),
    s("Build the upload-to-execution chains",
      """Where upload weaknesses exist, record the chain: upload → landing
path → serving context → execution (per the upload register's verdicts).
Executed chains carry the execution evidence.""",
      flags={"upload": True}),
    s("Build the race-to-state chains",
      """Where race findings exist, record the chain: race → duplicated
state → impact (balance, entitlement). The chain's evidence is the final
inconsistent state.""",
      flags={"accounts": True}),
    s("Build the client-side chains",
      """Where client findings exist (XSS + CORS + postMessage), record the
chain: injection point → script context → privilege (with the CSP record
qualifying reachability). Reachability claims cite the CSP analysis.""",
      flags={"webapp": True}),
    s("Build the business-logic chains",
      """Where logic findings exist, record the chain: rule bypass → value
effect (money, entitlement), with the sandbox-transaction evidence. Logic
chains cite the broken rule.""",
      flags={"payment": True}),
    s("Build the takeover chains",
      """Where takeover candidates exist (dangling DNS, reset poisoning,
OTP), record the chain: candidate → control proof → impact. Control proofs
carry the operator-permitted evidence only.""",
      flags={}),
    s("Test each chain's step order stability",
      """For each built chain, re-run its steps in a fresh session and record
whether the chain reproduces. Chains that reproduce are 'stable'; chains
that need luck are recorded as such — the report states stability truth.""",
      flags={}),
    s("Record every chain with its step evidence trail",
      """Record the chain register: each chain's steps, per-step evidence,
final impact, and stability. This register is what the report's impact
statements cite.""",
      flags={}),
    s("Score each chain's realistic impact",
      """For each chain, record the realistic impact (data classes exposed,
accounts affected, money at risk) — grounded in what the chain actually
demonstrated, not worst-case imagination. Realistic impact is the report's
impact statement.""",
      flags={}),
    s("Identify the chains that need operator decisions",
      """For chains whose completion needs actions beyond the permission
boundaries (claiming takeover resources, internal pivots, mass effects),
record the chain's current proof and the operator's next decision. The
boundary respect is part of the finding.""",
      flags={}),
    s("Deduplicate and merge equivalent chains",
      """Where multiple chains share a root cause, merge them under one
finding with all evidence trails. The merged register is cleaner and the
report honest — one root cause, one finding.""",
      flags={}),
    s("Verify no chain depends on out-of-scope steps",
      """Audit each chain's steps against the scope register; any chain step
that touched out-of-scope hosts is recorded and the chain's evidence is
re-anchored to in-scope steps only. Scope honesty survives to the report.""",
      flags={}),
    s("Record the chain-vs-finding map for the report",
      """Record the final map: every register finding either stands alone or
joins a chain, with its evidence location. The report generator reads this
map — completeness here is report completeness.""",
      flags={}),
    s("Build the exploit prerequisites document",
      """For each chain, record its prerequisites (accounts, positions, tools)
— the document a triager reads to reproduce. Prerequisites that name
provided accounts are redacted to role names.""",
      flags={}),
    s("Build the OAuth-account chains",
      """Where OAuth weaknesses exist (loose redirect validation, missing state),
record the chain: flow step → identity confusion → account effect, with the
operator's test-client evidence. The chain's proof is the confused identity's
observable state.""",
      flags={"auth_oauth": True}),
    s("Build the cache-poisoning chains",
      """Where cache findings exist (poisonable headers, deception), record the
chain: poison request → cached artifact → victims' view, with the fresh-client
re-fetch as proof. Victim reach claims cite the cache's actual audience.""",
      flags={"cache": True}),
    s("Build the OTP/MFA-downgrade chains",
      """Where MFA weaknesses exist (pre-OTP data, weak device tokens), record
the chain: bypass step → authenticated state → data effect, with the session
trace as evidence. The chain names which factor fell.""",
      flags={"mfa": True}),
    s("Build the mass-assignment chains",
      """Where mass-assignment findings exist, record the chain: extra field →
applied elevation → privilege effect, with the escalated account's subsequent
behavior as evidence. Applied-but-ineffective fields are not chains — honesty
first.""",
      flags={"api": True}),
    s("Build the CMS chains",
      """Where CMS findings exist (vulnerable plugin, exposed installer), record
the chain: surface → exploit proof → admin effect, grounded in the knowledge
store's CVE evidence and the live probe's confirmation.""",
      flags={"cms_wordpress": True}),
    s("Build the webhook-egress chains",
      """Where webhook SSRF exists, record the chain: webhook URL → internal
reach → leaked response data, staying inside the permission boundaries. The
chain's impact cites the internal surface reached.""",
      flags={"webhook": True}),
    s("Build the header-poisoning chains",
      """Where header findings exist (host poisoning, CRLF), record the chain:
header injection → poisoned artifact → victim effect (reset links, cached
pages), with the operator's mail evidence where mail is involved.""",
      flags={"params": True}),
    s("Build the dependency chains",
      """Where vulnerable dependencies exist with live evidence, record the
chain: version evidence → CVE behavior probe → actual effect on this target.
Version-only claims without live behavior stay candidates — the chain needs
the behavior.""",
      flags={"code": True}),
    s("Mark the chains the accounts' roles constrain",
      """For each chain, record which account roles it needs (from the
provided roles) — chains needing unprovided roles are recorded with the ask
named for the operator. The gate honesty continues to the end.""",
      flags={}),
    s("Record the chain register's final state",
      """Close the chaining work: chains, evidence, stability, impact, and
open asks. This is Phase 09's first half complete — the verification half
starts from this register.""",
      flags={}),
]

s = Seq(9, "VERIFY")

VERIFY = [
    s("Reproduce every critical/high finding from zero",
      """For each critical/high finding, start from a fresh session and
reproduce the full path; record the reproduction run's evidence. Findings
that reproduce are 'reproduced'; findings that need specific states are
recorded with those states named.""",
      flags={}),
    s("Build the minimal proof-of-concept for each finding",
      """For each finding, record the minimal request sequence that proves
it (fewest steps, smallest payloads). Minimality is triage kindness — the
PoC document per finding.""",
      flags={}),
    s("Independently question each finding's interpretation",
      """For each finding, write the strongest alternative explanation (a
feature, a documented behavior, a test artifact) and record what evidence
refutes it. Surviving refutation is what makes the finding real.""",
      flags={}),
    s("Check every finding against the program's known-issues list",
      """Cross-reference each finding with the program's disclosed/known list
(from the OSINT register); matches are recorded as duplicates-in-waiting.
The report's duplicates are flagged before submission, not after.""",
      flags={}),
    s("Verify severity honestly per finding",
      """For each finding, record the severity with its reasoning: what an
attacker without special position can do, per the chain map. Severity
inflation is refused — the reasoning is written per finding.""",
      flags={}),
    s("Verify each finding's evidence completeness",
      """For each finding, record whether the evidence trail has: request,
response, reproduction steps, and impact statement. Missing pieces are
filled now or the finding is marked incomplete — completeness is checked,
not assumed.""",
      flags={}),
    s("Redact secrets from every evidence artifact",
      """For each finding's artifacts, redact live secrets (hashed
references kept) while keeping reproducibility for the triager. Redaction
completeness is checked per artifact.""",
      flags={}),
    s("Verify no finding exposed real user data",
      """For each finding, record whether its proof touched real users' data
beyond the operator's own test accounts; touched proofs are re-run with
test data only. The re-run replaces the evidence.""",
      flags={}),
    s("Confirm each finding's scope compliance",
      """For each finding, record the scope register's rule that permitted
its probes. Findings whose probes lacked scope coverage are recorded as
'probed out of bounds — do not report' and excluded.""",
      flags={}),
    s("Re-verify the passes the registers claimed",
      """Sample the registers' 'pass' rows (safe code claims, absent
vulnerabilities) and re-run one probe per sampled row; confirmed passes are
recorded with the re-check. The report's pass claims deserve verification
too.""",
      flags={}),
    s("Check each finding's fix-suggestion reality",
      """For each finding, record the suggested fix and whether the code map
supports its feasibility (the fix site exists where the suggestion says).
Feasibility-grounded suggestions are the report's remediation lines.""",
      flags={"code": True}),
    s("Verify the false-positive audit trail",
      """Record the false-positive audit: findings removed during this phase
and why. The audit trail is the honesty record — the report's appendix.""",
      flags={}),
    s("Build the verification certificate per finding",
      """For each surviving finding, record the verification certificate:
reproduced (y/n), minimal PoC location, severity reasoning, refutation
check, evidence completeness. Certificated findings are what the report
includes.""",
      flags={}),
    s("Order the certificated findings for the report",
      """Record the report order: severity first, chains with their
standalone roots, then passes and context. The ordering is the report's
skeleton.""",
      flags={}),
    s("Re-verify chain stability one final time",
      """For each chain, re-run its minimal PoC once more; final stability
recorded. The report's stability claims cite this run.""",
      flags={}),
    s("Verify the target's own evidence of your activity is benign",
      """Record that the run's artifacts (uploads, accounts, requests) are
identifiable as test activity and benign — cleanup recommendations per
artifact. The operator's target should see a clean, identifiable test
visitor.""",
      flags={}),
    s("Assemble the evidence pack for handoff",
      """Record the evidence pack: registers, chains, certificates, PoCs,
and the verification audit — the complete honest record of what was tested
and what was found.""",
      flags={}),
    s("Cross-check the evidence pack against the scope register one last time",
      """Final scope audit: every artifact in the evidence pack maps to an
in-scope probe. The final audit record is the report's compliance
statement.""",
      flags={}),
    s("Verify no fabricated detail survived into the pack",
      """Scan the evidence pack for claims without evidence (unverified
versions, guessed endpoints, assumed behavior); strip or ground each. The
pack's every claim now has a source — this is the chain's integrity
statement.""",
      flags={}),
    s("Record the verification phase's completion state",
      """Close verification: findings certificated, chains stable, passes
re-checked, pack assembled. Phase 09's product is the report's raw
material — Phase 10 shapes it.""",
      flags={}),
]

s = Seq(9, "PERSIST")

PERSIST = [
    s("Re-test the top findings after time has passed",
      """For the top findings, re-run their PoCs after the run's configured
interval and record whether they still reproduce. Time-stable findings are
'persistent'; fixed-in-flight findings are recorded with the fix evidence.""",
      flags={}),
    s("Verify findings against deployment drift",
      """Record whether any finding's endpoint changed behavior across
deployments (from response fingerprints). Drift-affected findings are
marked with their drift window.""",
      flags={}),
    s("Check whether the target's team is actively fixing",
      """Record fix signals: changed responses on known-vulnerable endpoints,
new headers, version bumps. Active-fixing signals are context for the
report's timing.""",
      flags={}),
    s("Re-check the account gate's outstanding asks",
      """Record which asks (accounts, permissions) were never answered and
what the chain skipped as a result — the honest gap list for the operator.""",
      flags={}),
    s("Persist the run's own state for resumption",
      """Record the run's resumable state: registers, cursor, findings,
asks. A resumed run starts from here, not from zero.""",
      flags={}),
    s("Verify the evidence store's integrity chain",
      """Record the evidence store's hash-chain integrity (per the
platform's evidence records) — tamper-evidence checked and stated.""",
      flags={}),
    s("Persist the flag-state evolution record",
      """Record the chain's flag evolution (when each flag was set and by
which step) — the applicability decisions' audit trail.""",
      flags={}),
    s("Persist the skip decisions' audit trail",
      """Record every skipped step with its reason — the completeness
statement: what was not tested and why.""",
      flags={}),
    s("Persist the cost and budget record",
      """Record the run's spend (per the router's accounting) against its
budget — the cost honesty statement.""",
      flags={}),
    s("Verify no PII persists in the run's artifacts",
      """Record the PII audit: artifacts carrying real-user PII are redacted
or deleted per the intake's evidence rules. The audit record is the privacy
statement.""",
      flags={}),
    s("Persist the report-preparation manifest",
      """Record the manifest of everything Phase 10 needs: findings,
certificates, chains, registers, audits. The manifest is Phase 10's input
contract.""",
      flags={}),
    s("Record the persistence phase's completion state",
      """Close persistence: re-tests, drift, gaps, state, audits. The run's
material is now stable for reporting.""",
      flags={}),
]

s = Seq(9, "REGRESS")

REGRESS = [
    s("Re-run the full applicable plan's probe set once",
      """Re-run one probe per register row (the bounded representative), and
record any new differences — the regression sweep's purpose is catching
what changed while the chain ran.""",
      flags={}),
    s("Diff the new sweep against the first registers",
      """Record the diff: rows whose verdicts changed, new rows, missing
rows. Diffed rows with new verdicts re-enter verification.""",
      flags={}),
    s("Re-check the account-gated steps that got accounts late",
      """For steps that were gated and then got accounts, record their final
verdicts (the gate resumed them mid-run — the register states each).""",
      flags={}),
    s("Verify the registers' coverage statement",
      """Record the coverage statement: steps applicable (count), run
(count), skipped with reasons (count), failed (count). The coverage number
is the chain's completeness claim — honest, not aspirational.""",
      flags={}),
    s("Record the regression phase's completion state",
      """Close regression: sweep, diff, re-checks, coverage. The chain's
testing record is final.""",
      flags={}),
]

STEPS = CHAIN + VERIFY + PERSIST + REGRESS

PHASE_DEF = PHASE(
    9, "Exploit Chaining and Verification",
    "Findings become chains, chains face independent verification, and the "
    "run's honesty is persisted: every claim certificated, every skip recorded.",
    STEPS)
