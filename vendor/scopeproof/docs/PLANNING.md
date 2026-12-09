# Planning layer and approved active tests

Two questions a buyer asks about a tool like this: *does it think about what to
test*, and *what happens when it does something*. This document answers both
with what the code actually does.

## 1. The planner reads a page and decides

`scopeproof/planner.py` takes one recorded exchange and builds a model of the
page from the record alone:

| Read from the record | Used for |
| --- | --- |
| query parameters | which inputs to probe |
| forms: action, method, named inputs | GET fields are testable, POST forms are handed to a person |
| links (absolute, de-duplicated) | the surface a person should walk next |
| cookies: name and attributes | signals that the page carries a session |
| `Server`, `X-Powered-By`, `<meta generator>` | technology context in the proposal |
| status and content type | a 3xx has no body to reflect into, so reflection is not proposed |

Then `planner.plan()` asks each test in the fixed catalog one question:
*does this page justify you, and why?* A test that returns a reason becomes a
proposal with the exact requests it would send, the request count, the risk, the
expected result, and why it is safe. Tests that do not apply produce nothing, so
the plan is short and every line has a reason a client can read.

The planner sends nothing. It has no socket code in it at all.

`planner.manual_notes()` covers the work the gate will not carry: a POST form on
a GET-only engagement, or an object identifier that needs two accounts. Those
become proposals for a person with the reason spelled out, not silent skips.

## 2. The test catalog is fixed in code

`scopeproof/active.py` holds five tests. There is no plugin path, no config file
that adds a test, and no way for the tool to write one for itself.

| Test id | What it sends | What a hit looks like |
| --- | --- | --- |
| `param-reflection` | one GET per URL input with the marker `<spx7Qz9>` in it | the marker comes back inside the HTML with its angle brackets intact |
| `param-sqli-error` | one GET with a single quote in the first input | database error text in the response |
| `open-redirect` | one GET with `https://scopeproof.invalid/redirect-target` in a destination-looking parameter (`next`, `url`, `return`, `redirect`, ...) | a `Location` header pointing at that host |
| `cors-origin` | one GET on a data endpoint with `Origin: https://scopeproof.invalid` | the server echoes that origin, worse with credentials |
| `sensitive-paths` | four GETs: `/.git/config`, `/.env`, `/server-status`, `/backup.zip` | HTTP 200 with content matching that file |

Every one of them is a read. None changes server state, none guesses a
credential, none walks a directory, none fuzzes, none replays a known attack.
The marker is a string the tester invents, so its presence in a response can
only mean the server echoed it.

A negative result is recorded too: "3 inputs tested, every one encoded
correctly" is a sentence a client will pay for, and it appears in the report.

## 3. Approval is the only door

A proposal sits in the store with status `proposed`. It moves only through
`Store.decide_plan`, which refuses:

- a decision other than `approved` or `rejected`;
- an approval with no person named, or no reference (ticket, email, message id);
- a second decision on a test that already has one.

On approval the request list is hashed and stored. `plans.run_approved()` refuses
to run an approved plan whose request list no longer hashes to that value, so
what runs is exactly what was approved. After the run the plan is `run`, and
running it again does nothing: the approval was spent on one execution.

`run_approved()` only ever looks at plans in status `approved`. There is no flag
that runs everything, no "trust me" mode, and no path from the planner to the
network.

```
recorded page ──► planner ──► proposal (status: proposed, nothing sent)
                                  │
                    named person approves against a reference
                                  ▼
                       frozen request list (sha256)
                                  ▼
              GatedClient.fetch ──► ScopeGate.check ──► network
                                  ▼
                     evidence ──► finding with plan_id
```

The gate is untouched by all of this: an approved test is still checked for
host, scheme, port, path prefix, method and resolved address, still paced, still
counted against the request budget, and still refused if it leaves scope. In the
demo the open-redirect probe is approved, sent, and the hop it provokes to
`scopeproof.invalid` is refused by the gate. The finding stands on the recorded
`Location` header, and the refusal is in Appendix B.

## 4. What the report says

Appendix D lists every proposal: the test, the target, the request count, the
status, the person who approved it, the reference they approved it against, and
the result. Findings produced by an active test carry the same approval in their
evidence tags, and their `source` reads `active:<test id>` with proof level
`recorded_activity`.

The digest covers the plan as well as the findings and exchange hashes, so a
re-issued report that dropped or added an approved test no longer matches.

## 5. What this is not

- Not a scanner that runs a list against a host. A proposal is per page and per
  test, and a person approves that page and that test.
- Not a payload library. There are no attack strings: one invented marker, one
  quote, one unused domain, one foreign `Origin`.
- Not able to test POST endpoints, authentication, sessions, business logic or
  rate limits. Those are written down as work for a person, with the reason.
- Not able to add a test at runtime. A new test is a code change reviewed like
  any other, and the skill catalog rule applies to it: the agent never writes
  its own capability.
