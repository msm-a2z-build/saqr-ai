"""Phase 10 — Report, retest, monitoring, and knowledge feedback.

The chain's product: a report every claim of which has evidence, a retest
plan the org can run, a monitoring loop for what changed, and a knowledge
feedback step that maps what this target taught back into the CVE/CWE store
the next run starts with.
"""
from base import PHASE, Seq

s = Seq(10, "REPORT")

REPORT = [
    s("Write the executive summary from the certificates only",
      """Write the executive summary from the verification certificates: what
was tested, the top risks by realistic impact, and what the org should do
first. Every sentence traces to a certificate — no new claims in the
summary.""",
      flags={}),
    s("Write each finding's full report entry",
      """For each certificated finding, write the entry: title, severity with
reasoning, affected surface, evidence trail (requests/responses),
reproduction steps, impact statement, and the feasibility-grounded
remediation. The entry is self-contained — a triager needs nothing else.""",
      flags={}),
    s("Attach each chain's impact narrative",
      """For each chain, write the narrative: the steps' logic, the evidence
per step, and the realistic impact — written so a non-expert executive
understands the risk and a triager can reproduce.""",
      flags={}),
    s("Score severities with CVSS from the evidence",
      """For each finding, compute the CVSS vector from the demonstrated
behavior (per the platform's severity engine), and record the vector with
the reasoning for each metric choice. The vector is evidence-grounded, not
guessed.""",
      flags={}),
    s("Write the passes and safe-areas section",
      """Write the honest passes: what was tested and found sound, with the
re-check evidence. The passes section is the report's credibility anchor —
it shows the chain's coverage.""",
      flags={}),
    s("Write the coverage statement",
      """Write the coverage statement: applicable steps, executed, skipped
with reasons, failed — the chain's completeness in numbers, with the skip
audit referenced.""",
      flags={}),
    s("Write the scope-compliance appendix",
      """Write the compliance appendix: the scope register, the probes'
scope mapping, and the permission boundaries respected (skipped steps and
why). The appendix is the program's own audit artifact.""",
      flags={}),
    s("Write the account-asks record",
      """Write what the chain asked for (accounts, permissions) and what it
skipped awaiting them — the operator's roadmap for a deeper next run.""",
      flags={}),
    s("Write the false-positive audit appendix",
      """Write the false-positive audit: removed findings and why — the
report's honesty record.""",
      flags={}),
    s("Assemble the reproducible evidence pack per finding",
      """For each finding, assemble the evidence pack (requests, responses,
PoC, screenshots if any) with secrets redacted and hashes recorded. The
pack is the finding's attachment.""",
      flags={}),
    s("Write the remediation roadmap by priority",
      """Write the remediation roadmap: fixes ordered by risk, each with its
finding reference, the fix site (from the code map), and the verification
test the retest phase will run. The roadmap is actionable in one pass.""",
      flags={}),
    s("Write the executive risk statement",
      """Write the risk statement: the org's exposure in plain language —
what an attacker with each finding could reach (per the chains), and the
honest boundaries of what this run could test.""",
      flags={}),
    s("Render the report in the program's required format",
      """Render the report per the intake's reporting rules (platform
format, severity tiers, embargo) — the platform's report export produces
the document; this step records the rendering choices and the export's
location.""",
      flags={}),
    s("Prepare the submission notes per finding",
      """For each finding to submit, write the submission notes: the program's
category, the duplicate-risk flags (from the known-issues check), and the
questions the triager will ask with the answers ready. Prepared notes are
the difference between accepted and pending.""",
      flags={}),
    s("Write the retest criteria per finding",
      """For each finding, write the retest criteria: the exact probe whose
changed behavior proves the fix, so the retest phase is mechanical.""",
      flags={}),
    s("Write the monitor configuration for this target",
      """Write the monitoring plan: which surfaces to watch (from the
registers), at what cadence, and what changes mean (new endpoints, version
shifts, new subdomains). The monitor phase runs from this plan.""",
      flags={}),
    s("Record the report's own integrity statement",
      """Record the integrity statement: every claim's evidence location, the
verification audit's summary, and the pack's hash. The statement is the
report's signature.""",
      flags={}),
    s("Write the knowledge feedback list",
      """Write what this target taught: new patterns found, register rows
that generalized, and the knowledge-store updates the next run should
start with. The feedback list goes to the knowledge phase.""",
      flags={}),
    s("Write the operator debrief notes",
      """Write the debrief: what the chain did in order, where it stopped
and why (the stops' reasons verbatim), and what the operator should decide
next (accounts, permissions, claims). The debrief is the human-readable
run story.""",
      flags={}),
    s("Close the reporting phase with the final manifest",
      """Close with the final manifest: report location, evidence packs,
registers, audits, and the knowledge feedback. The chain's product is
complete and located.""",
      flags={}),
]

s = Seq(10, "RETEST")

RETEST = [
    s("Build the mechanical retest suite from the retest criteria",
      """From each finding's retest criteria, build the retest suite: one
probe per finding, machine-checkable. The suite is the fix verification's
definition.""",
      flags={}),
    s("Run the retest suite on the current deployment",
      """Run the suite and record per-finding verdicts: fixed (behavior
changed as the criteria define), not fixed, partially fixed. Verdicts cite
the probe responses.""",
      flags={}),
    s("Verify fixes did not break neighboring surfaces",
      """For each fixed finding, re-run the neighboring registers' probes
(the fix site's adjacent rows) and record regressions. Fix regressions are
findings too.""",
      flags={}),
    s("Verify fix completeness against the chain map",
      """For each fixed chain root, record whether the chain's other steps
were addressed (fixing one step leaves the chain half-alive). Half-fixed
chains are the finding.""",
      flags={}),
    s("Re-test the previously-skippped surfaces when permissions arrived",
      """For surfaces skipped on permission grounds, record which now have
permission and run their probes — the second pass the first run owed.""",
      flags={}),
    s("Re-test with the roles that arrived late",
      """For gates that waited on roles, record the now-complete verdicts
per role — the access matrix's final state.""",
      flags={}),
    s("Record the retest report",
      """Record the retest report: per-finding verdicts, regressions,
half-fixes, and the new-passes. The retest report is the follow-up
submission's basis.""",
      flags={}),
    s("Update the report's statuses per the retest",
      """Record each finding's lifecycle status (open, fixed, partially
fixed, regressed) with the retest evidence. Statuses cite probes.""",
      flags={}),
    s("Write the fix-quality assessment",
      """For each fix, record its quality (root-cause fix vs mitigation) per
the code evidence where available. Quality assessments ground the roadmap's
next iteration.""",
      flags={"code": True}),
    s("Record the retest phase's completion state",
      """Close retest: suite, verdicts, regressions, statuses. The target's
current truth is recorded.""",
      flags={}),
]

s = Seq(10, "MONITOR")

MONITOR = [
    s("Baseline the current state fingerprints",
      """Record the current fingerprints: headers, versions, bundle hashes,
subdomain set, endpoint statuses. The baseline is what the monitors diff
against.""",
      flags={}),
    s("Watch for new subdomains since the baseline",
      """Diff the subdomain register against fresh CT/DNS reads and record
newcomers. Newcomers join the next run's register.""",
      flags={"subdomains": True}),
    s("Watch for bundle changes and new endpoints",
      """Diff bundle hashes; on change, re-extract endpoints and record the
delta. Deltas are the new-surface list.""",
      flags={"js_files": True}),
    s("Watch for version and header shifts",
      """Diff server/framework fingerprints and security headers against the
baseline; record shifts. Version shifts feed the knowledge store's CVE
checks.""",
      flags={"framework": True}),
    s("Watch the fix signals on known findings",
      """Re-run the retest suite's probes per the monitoring cadence and
record verdict changes. Verdict changes update the statuses.""",
      flags={}),
    s("Watch for new cloud storage references",
      """Diff the cloud register against fresh asset scans and record new
buckets/containers. Newcomers get the same exposure checks.""",
      flags={"cloud": True}),
    s("Watch the target's public repos for new material",
      """Diff the repo inventory for new repos/commits; scan new material
for secret shapes. New leaks are findings.""",
      flags={}),
    s("Watch the program's policy changes",
      """Diff the program's scope/policy text against the intake's record;
record changes (new scope, new prohibitions). Policy changes re-bind the
chain's boundaries.""",
      flags={}),
    s("Watch the archive for newly-indexed paths",
      """Diff archived-page records for newly indexed paths; probe newcomers
per the register's rules. Newcomers join the endpoint register.""",
      flags={"endpoints": True}),
    s("Record the monitoring cycle's findings and cadence health",
      """Record the cycle: deltas found, probes run, and whether the cadence
is sustainable (cost and rate honesty). The cycle record tunes the next
cadence.""",
      flags={}),
]

s = Seq(10, "KNOWLEDGE")

KNOWLEDGE = [
    s("Map each finding to its CWE classes",
      """For each certificated finding, record its CWE mapping (from the
knowledge store's classes) and the mapping's reasoning. The mappings are
the knowledge feedback's spine.""",
      tools=["kb"], flags={}),
    s("Record the CVE patterns this target confirmed",
      """For findings matching known CVE patterns (from the knowledge store's
matches), record the CVE references and what this target's instance added.
Confirmed patterns strengthen the store's relevance weights.""",
      tools=["kb"], flags={}),
    s("Record the novel patterns this target revealed",
      """For findings that did not match store patterns, record the pattern
description (surface, behavior, evidence shape) as a candidate entry. Novel
patterns are the store's growth.""",
      flags={}),
    s("Record which chain steps earned their keep",
      """From the coverage and finding maps, record which steps produced
findings on this target class — the feedback that tunes future runs'
emphasis (data-grounded, not fashion).""",
      flags={}),
    s("Record which chain steps wasted their probes",
      """Record the steps that produced nothing on this class, with the
honest context (stack makes them moot). Waste records tune applicability
conditions.""",
      flags={}),
    s("Update the applicability vocabulary proposals",
      """Where this run needed a flag the vocabulary lacks, record the
proposed flag and the steps that would use it. Proposals are the
vocabulary's growth path — reviewed, then added.""",
      flags={}),
    s("Record the stack-family insights",
      """Record the stack-specific insights (framework quirks, edge
behaviors) with their evidence — the next same-stack run starts ahead.""",
      flags={}),
    s("Record the org-specific honest context",
      """Record the org's response patterns (fix speed, communication) as
context for future runs' expectations — context, not judgment.""",
      flags={}),
    s("Feed the knowledge store the run's distilled rows",
      """Record the distilled rows (patterns, CWE maps, stack insights) into
the knowledge feedback store per the platform's store contract. The next
run's Phase 00 reads these.""",
      tools=["kb"], flags={}),
    s("Close the chain with the final statement",
      """Close the chain: the run's story in one paragraph — what was tested,
what was found, what was honestly not tested, and what the next run should
do first. The closing paragraph is the chain's last record.""",
      flags={}),
]

STEPS = REPORT + RETEST + MONITOR + KNOWLEDGE

PHASE_DEF = PHASE(
    10, "Report, Retest, Monitoring, and Knowledge",
    "The product and the loop: evidence-grounded reporting, mechanical "
    "retests, honest monitoring, and knowledge fed back for the next run.",
    STEPS)
