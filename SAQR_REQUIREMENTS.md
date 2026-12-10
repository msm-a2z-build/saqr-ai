# Saqr AI - requirements as stated by the owner

Source of truth. Every one of these came from him directly on Telegram.
Where a line says stated, it is his own requirement, not an interpretation.

## Product shape

1. The product is the mastermind. Any model he adds is only the thinking layer.
   He adds a model, starts it, and the system analyzes, discovers and tests.
   Model agnostic: no provider hardcoded, switchable per session.
2. Terminal first. The terminal is the core product. The website is a dashboard
   and a model picker, not the product.
3. The terminal must talk to the model, take his replies, and let him switch
   model from inside the session. The switch is a recorded row.
4. Everything the model does is a recorded row: user turn, model reply, tool
   proposal, approval, refusal, result.

## The core rule he stated

5. It must not infer. It must execute, prove, verify, then state the result.
   No finding without a verbatim proof. The verifier may not approve its own
   finding. The report gate refuses anything not proven.
6. Anything not executed is written as not executed. A declaration is never
   counted as coverage.

## Coverage and exit

7. The exit condition is coverage with a coverage record, not hunting a single
   critical. A loop told to keep going until it finds a critical will fabricate.
8. Three result states stay separate: not applicable with reason, not run with
   reason, ran with proof met true or false.

## Playbook layer

9. Many entries per domain. He asked for 500 then raised it to 1000. The number
   is not the value: every entry must carry a specific technique, what it looks
   for, and a machine-checked proof condition. An entry that only says be
   stronger is rejected by lint and cannot pad the count.
10. Entries chain in order and each keeps its own row.
11. The planner selects which entries apply to a given target and records the
    rest as not run with a reason. Running every entry against every target
    would take days.
12. Payloads and exploitation are part of this: each payload entry carries the
    technique, the payload itself, the response that shows it worked, and its
    proof condition.
13. WAF and Cloudflare bypass are techniques with a selector, not a flat
    command list. They go stale and responses differ per site.

## Domains

14. Web, network, mobile and web3 are all first class, with their CVEs and their
    skills. Not web only.
15. CVEs for mobile and network come from the local NVD index, mapped from nmap
    product and version to CPE, never guessed by name similarity.
16. Web3 needs its own intel source (SWC registry plus a known exploit set) in
    its own table so it is never read back as NVD coverage.

## Safety and scope

17. Everything executes only inside a signed scope. The gate must hold even when
    the model is trying hard to get through. A payload aimed outside the scope
    is refused and recorded, not merely discouraged.
18. Program policy is read and checked before any traffic. Refusal names the
    deciding line.
19. Accounts are requested through the terminal without echo, used for that run
    only, never written to the audit chain or the evidence store. Never through
    chat.

## Acceptance tests

20. PortSwigger Web Security Academy: benchmark on the labs, apprentice to
    expert. Account in his name. Academy terms read first. No promise of all
    270 labs.
21. Final acceptance: a real in-scope target on HackerOne and Bugcrowd, in a
    program whose policy allows the kind of testing the tool does.
22. After the build: a full sourced comparison against Hermes and ARTEX, what
    we lack, and what to add to beat them by a clear margin.

## Delivery

23. Runs 24 hours a day until the product is finished. He provides a VPS,
    possibly tomorrow or the day after. The build is not blocked on it; the VPS
    is needed at deployment.
24. English default, Arabic option, dark theme default. No usage limits in the
    product.

## Language and stack: decided

His answer on the same day, and it is the architecture decision, not a preference:

- Two languages only. Python for the backend, the core engine, the agents, multi-agent
  orchestration, the research engine and security tool integration. TypeScript for the frontend,
  the dashboard, the research workspace, task management, results display, and talking to the
  engine.
- PostgreSQL is the primary database. Redis only when there is a real need for cache and job
  management, not now by default.
- Go, Rust and any extra language are forbidden just for future readiness. A new language is added
  only when a real, proven technical need cannot be met efficiently with what is there.
- The architecture must be designed from the start so a service written in another language can be
  added later without rebuilding the system or disturbing what works: clean boundaries between the
  engine and anything that executes. That is a boundary requirement, not permission to build other
  services now.
- Priority is a product that actually works: fastest development, least complexity, while keeping
  the ability to scale.

This supersedes the earlier five-language list he sent at 10:49, which is kept below only as the
record of what he first described. Where the two disagree, this section is the decision.

### The 10:49 list, kept as the record of what he first described

1. Python - the core engine: AI agents and multi-agent orchestration, planning and decisions,
   vulnerability and result analysis, integrating Burp, Nmap, Semgrep, Ghidra, HTTP request and
   response analysis, fuzzing automation and vulnerability research, model gateway, memory and RAG.
   Tech: FastAPI, Pydantic, SQLAlchemy, asyncio.
2. TypeScript - the interface: dashboard, agent command center, research workspace, attack surface
   graph, projects and tasks, evidence and reports, realtime with the engine.
   Tech: React, Next.js, Tailwind CSS, WebSocket.
3. Go - execution and infrastructure: running many tasks in parallel, worker management, managing
   tool processes, high performance recon services, handling thousands of tasks and requests,
   standalone execution services. Tech: Goroutines, gRPC, Cobra.
4. Rust - sensitive and high performance components: efficient data processing, sensitive sandbox
   components, parsers for data and protocols, specialised analysis tools, components needing
   precise memory control. Tech: Tokio, Serde, Axum.
5. SQL - the database: projects and users, assets and findings, evidence and research results, tasks
   and execution log, linking results together. Tech: PostgreSQL, Redis, pgvector.

Additional languages for research, which Saqr must be able to work with rather than be written in:
C/C++ for fuzzing and binary research and memory analysis, Java for Android and some web apps,
Kotlin for Android, JavaScript for web and client-side, PHP for WordPress and PHP apps, C# for .NET
apps, Bash for running tools and automating Linux environments.

His closing line on that list, which the decision above keeps: the platform does not have to be
written in all these languages, the engine has to know how to work with tools and projects written
in them.

### Where the build stands against the decision

- Python with FastAPI: built and running. The engine, the CLI, the playbooks, the skills, the
  evidence store and the report export all run today.
- TypeScript with Next.js, React and Tailwind: built. The console and dashboard are a static export
  reading the engine's own console builder.
- PostgreSQL: not used yet. The evidence store and the run registry are SQLite today. The migration
  is decided and not started. Measured size, so it is not guessed at: 6 modules touch sqlite3
  directly (the vendored evidence store at 774 lines and 55 touchpoints, catalogue 24, intel 16,
  security bridge 16, runs 9, db/store 9), about 129 SQL call sites and 56 DDL statements. It is a
  storage change, not a redesign, and it is bigger than a contained change.
- Redis: not used, by his instruction, until a real need appears.
- Go and Rust: not present, and not to be added without a proven need.
- Pydantic and SQLAlchemy: SQLAlchemy is the intended access layer for the Postgres move. The API's
  request and response models are its own today, not Pydantic.
- Research languages: the engine drives external tools as processes and reads their output, which
  is how it works with projects in C/C++, Java, Kotlin, JavaScript, PHP, C# and Bash today. It does
  not parse those languages itself.
