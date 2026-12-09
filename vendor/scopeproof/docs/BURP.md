# Burp Suite as a provider: what is built, and what it would take to verify it

This note exists because the Burp provider is the one part of the platform that is written,
tested against a fake transport, and has never met a real Burp. Saying that plainly is the
point of the document. Everything below is what a person would have to install and do to
turn that into a proven claim.

## What is built

`scopeproof/burp.py` connects to PortSwigger's MCP Server extension over Streamable HTTP at
`/mcp` and maps the extension's own tool names onto a permission registry:

- 14 read tools allowed: proxy history, sitemap, issues, scope, config reads.
- 8 tools that change something inside Burp are `ask`, so they need a named human decision
  each time: intercept state, task engine state, project and user options, active editor
  contents, repeater tabs, send to intruder.
- 2 send tools allowed but never ungated: `send_http1_request` and `send_http2_request`.
  Every request they send passes the scope gate and the stop switch first, and is recorded as
  an exchange whose note carries the tool name and the server name and version that produced
  it.
- 3 Pro-only tools are `ask`: Collaborator payload generation, Collaborator interactions,
  scanner issues. On a Community edition the extension does not serve them at all, so they
  never appear in the tool list and any call to them is denied by default like any other
  name nobody reviewed.
- Anything the extension reports that is not in that list is denied by default.

The gating, the recording and the default deny are proven with a fake transport in
`tests/test_mcp.py`. That proves the rules, not Burp's behaviour. `describe()` reports
`verified_against_real_burp: false`, and it should keep saying that until someone runs the
steps below and records the result.

## What a person has to install and do

1. **Burp Suite Professional.** Community will not do: the scanner and Collaborator tools are
   Pro-only, and those are the ones a hunter actually wants through the provider.
2. **The MCP Server extension** from `github.com/PortSwigger/mcp-server`, built or downloaded
   as a jar and added through Burp's Extender tab. The extension version this code was written
   against is 1.4.0; its tool names come from the parameter classes in `Tools.kt`, so a later
   extension version can rename a tool. If one is renamed, the registry denies the new name
   until someone reviews it, which is the safe direction but means the provider looks broken
   until the registry is updated.
3. **Turn the extension on** and note the port it listens on (9876 by default) and the API key
   it prints. The provider connects to `http://127.0.0.1:9876` by default.
4. **Drive it once by hand**, from a machine with a display, in the engagement's directory:

   ```python
   from scopeproof import burp
   from scopeproof.scope import ScopeGate
   from scopeproof.evidence import Store

   provider = burp.connect("http://127.0.0.1:9876", engagement=engagement,
                           gate=ScopeGate(engagement), store=store, audit=audit,
                           approver=lambda name, args: True)   # a real decision, recorded
   print(provider.describe())          # server name, version, protocol, tool list
   provider.send("GET", "https://in-scope.example/")        # must pass the gate
   provider.send("GET", "https://out-of-scope.example/")    # must be refused
   ```

5. **Check three things in the record, not in the console.** A real Burp is proven by:
   - `describe()` showing the extension's own `serverInfo` name and version, not `"?"`;
   - one `send` recorded as an exchange whose note names the tool and that version;
   - one refusal recorded with a scope reason, and nothing sent for it.

## What it costs

- **Money:** a Burp Suite Professional subscription. The page that computes the price,
  `https://portswigger.net/buy/pro`, showed **$499 per user per year** on the 1-year option
  when it was read on 2026-12-10. PortSwigger prices the 3-year and 10-year options lower per
  year and quotes through a form; treat the figure above as what that form showed on that
  date, not as a standing price.
- **A machine that can host it:** a desktop with a display and a few GB of RAM for Burp plus a
  browser. The machine this code was built on has 1 vCPU, 1,993 MB total memory and no display,
  which is why the verification has not happened here. It is not a matter of effort.
- **Time:** about half an hour to install Burp, add the extension, read the port and key, and
  run the four lines above. The refusal and the exchange then appear in the evidence database
  without further work.

## What this document is not

It is not a claim that Burp is integrated. Nothing in the product reports Burp as present:
`scopeproof tools list` shows it absent, `scopeproof tools discover --json` carries it as
absent with the reason, and the SPEC_STATUS row for it stays partial with "never driven
against the real Burp extension" in the missing column.
