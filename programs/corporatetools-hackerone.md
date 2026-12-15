# Corporate Tools — HackerOne program policy (operative copy)

Source and fidelity: composed from the program's published policy on HackerOne
(https://hackerone.com/corporatetools/policy_scopes), taken verbatim from the
bugbounty.fyi mirror that copied hackerone.com on 11 Dec 2026 and was checked
word for word against it (read again 15 Dec 2026). This file is the machine
operative extract, phrased for the policy parser; the mirror page remains the
full verbatim reference. Program is public, accepting reports, with HackerOne
Gold Standard Safe Harbor. Rewards: Critical $2,000-$5,000 (epik.com assets
capped at $1,500), High $750-$1,000, Medium $300-$500, Low $100-$250.

## In scope — assets

2fa-enroll.corporatetools.com
accounts.epik.com
accounts.northwestregisteredagent.com
accounts.registeredagentsinc.com
adm.epik.com
alpha2.kc.epik.com
alpha.kc.epik.com
api.agentprocessing.com
api-authed.epik.com
api.corporatetools.com
api.epik.com
ats.corporatetools.com
beta.kc.epik.com
builder-api.corporatetools.com
builder.corporatetools.com
cartographer.corporatetools.com
chat-agent.corporatetools.com
chat.corporatetools.com
comms-email-webhooks.corporatetools.com
comms-livechat.corporatetools.com
con-troll.epik.com
corp-appointment-scheduling.com
ct-frontend.corporatetools.com
ct-reports.corporatetools.com
data-map-client-docs.corporatetools.com
delta.kc.epik.com
digitalwallets.corporatetools.com
dipswitch.corporatetools.com
docs-userapi.epik.com
embed.securepay.onlineaccount-payments.com
epik.com
epsilon.kc.epik.com
escrow.epik.com
esign.corporatetools.com
gamma.kc.epik.com
https://www.northwestregisteredagent.com/get-a-free-account
iam.corporatetools.com
icarus-callbacks.corporatetools.com
icarus-public.corporatetools.com
id-1.epik.com
id-2.epik.com
id.corporatetools.com
id.epik.com
id.northwestregisteredagent.com
id.registeredagentsinc.com
industry-insights-api.corporatetools.com
legal-api.corporatetools.com
legal-portal.corporatetools.com
m1.corporatetools.com
mcp.northwestregisteredagent.com
meet2.corporatetools.com
mobile-messaging-api.corporatetools.com
my.epik.com
nameliquidate.com
northwestregisteredagent.com
notifications.corporatetools.com
notifications-coverage.corporatetools.com
notifications-docs.corporatetools.com
notifications-gem.corporatetools.com
profiler.corporatetools.com
quickpay.corporatetools.com
quickpay.northwestregisteredagent.com
quickpay.registeredagentsinc.com
rdapd.epik.com
rdap.epik.com
rdap-whois.epik.com
registeredagentsinc.com
registrar.epik.com
scout.corporatetools.com
securepay.onlineaccount-payments.com
stageline-api.corporatetools.com
stageline.corporatetools.com
static.corporatetools.com
static.onlineaccount.net
suspended.epik.com
tokenizer.onlineaccount.net
tokenizertest.corporatetools.com
usersapiv2.epik.com
v2-api.corporatetools.com
v2-api-docs.corporatetools.com
v2-beta.corporatetools.com
v2-chat.corporatetools.com
v2.corporatetools.com
v2-legal.corporatetools.com
v2-workflows-public.corporatetools.com
workflows.corporatetools.com
workflows-frontend-livechat.corporatetools.com
workflows-livechat.corporatetools.com
workflows-qa.corporatetools.com
www.agentprocessing.com
www.corporatetools.com
www.epik.com
www.onlineaccount.net
www.registeredagentsinc.com
*.corporatetools.com
*.epik.com
*.onlineaccount.net

Subdomains that are not listed by name fall under their wildcard
(*.corporatetools.com, *.epik.com, *.onlineaccount.net), which is capped at
Low. All subdomains under *.corporatetools.com that are not expressly defined
in the scope table above are ephemeral/dev hosts in scope under that wildcard
with a Low cap. A Critical finding can be rewarded up to $5,000 when it sits
on api.corporatetools.com, www.onlineaccount.net,
accounts.northwestregisteredagent.com, tokenizer.onlineaccount.net or
securepay.onlineaccount-payments.com, or when it is a validated API
vulnerability on a Critical-tier asset, or when it gives unauthorized access
to personal information or leaks it. A finding on an unlisted host that
directly affects a listed asset may be rated by its impact on the listed
asset. The Website Hosting platform (customer containers, shared database,
host servers) is in scope at up to Critical. tokenizertest.corporatetools.com
is in scope for pentest use with a Medium severity cap.

## Out of scope — do not test these

bitmitigate.epik.com
tp-nl.epik.com

## Pattern exclusions

Hosts whose name contains "test" or "staging" under any of the program's
zones are excluded, as are hosts whose name contains "api-v3" under the
corporatetools and onlineaccount zones, and hosts under the at. tiers of the
main zone (the *.at.corporatetools.com and *.at.two.one.corporatetools.com
patterns). These pattern exclusions apply before the wildcard cap. The
machine-readable list lives beside this file
(programs/corporatetools-exclusions.yaml) and the target builder applies it
before any traffic.

## Testing credentials

Free accounts into the client portal may be created at
https://www.corporatetools.com/create-account/ and on other asset signup
pages. Name every account First Name: HackerOne, Last Name: your HackerOne
username, and create no more than 3 test accounts per researcher. Only
interact with accounts you own or with explicit permission of the account
holder. Stop when you reach personal information of anyone other than
yourself: collect, download, copy, or keep nothing beyond the minimum PI
needed to show the issue, and say in the report that PI was seen. Real
filings and real charges must never be completed: stop before the final
submit or pay step and use only card-network test card numbers. Payment
disputes and chargebacks are not part of testing. You must not send messages
to people or numbers that are not yours, and contacting staff through live
chat, phone, support email, website forms, consultations or call-back
requests is refused by the policy. Do not put malware on our systems: a
proof for upload or code execution uses a harmless file or command. All HTTP
requests must include your HackerOne handle as a custom HTTP header:
X-HackerOne-Handle with your own handle as the value, so activity
correlates with the report.

## Eligible findings (accepted)

subdomain takeover and dangling DNS with proven exploitability and
timestamped evidence, information disclosure and data exposure with the
complete request and response trail, authentication and authorization
weaknesses with the complete trail and a realistic method of discovering
object IDs, remote code execution and injection with the exact payload, the
exact execution point and a safe proof. Reports need detailed reproducible
steps, a working manually verified proof of concept, and the handle header;
AI-assisted research is allowed and every finding must be verified with a
working reproduction.

## Excluded vulnerability classes (not eligible)

clickjacking on pages with no sensitive actions; CSRF on unauthenticated
forms or forms with no sensitive actions; attacks requiring MITM or physical
access to a user's device; previously known vulnerable libraries without a
working proof of concept; CSV injection without demonstrating a
vulnerability; missing best practices in SSL/TLS configuration; any activity
that could lead to the disruption of our service (DoS, DDoS); content
spoofing and text injection without an attack vector or HTML/CSS
modification; missing best practices in Content Security Policy; missing
HttpOnly or Secure flags on cookies; missing email best practices (invalid,
incomplete or missing SPF/DKIM/DMARC records); tabnabbing; open redirect
unless an additional security impact can be demonstrated; issues that
require unlikely user interaction; XSS in Dashboard inputs; CSRF on
*.epik.com; software version disclosure, banner identification and
descriptive error messages or headers; vulnerabilities only affecting users
of outdated or unpatched browsers; on the AI chat assistants and MCP
endpoints, jailbreaks, offensive or incorrect output, hallucinations, and
disclosure of prompts or system instructions with no data impact.

## Special host rules

Administrative and data-platform hosts (names containing dagster, trino,
jupyter, grafana, harbor, vault, admin.id, -mcp, or monitoring) are in scope
for authentication and authorization findings only: no jobs, and no data
queries beyond a single existence check; these fall under the Low wildcard
cap. On the AI chat assistants and MCP endpoints, access to another
customer's data or actions through the assistant or its tools,
authentication or authorization bypass on AI or MCP endpoints, and data
leaks between customers are the in-scope classes. Reports against ephemeral
domains must be submitted within 1 week of the proof-of-concept execution,
with the full evidence bundle: timestamp of the PoC with timezone, proof the
handle header was sent, the complete raw HTTP trail, the affected subdomain,
the vulnerability type, proof of impact, numbered reproduction steps from a
fresh session, and screenshots or video. Disclosure is mutual only, through
HackerOne's process.
