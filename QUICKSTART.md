# Ten minutes on your laptop, no server, no database

You need Python 3.10+ and a terminal. That is the whole installation.

```bash
git clone <this repo> && cd nawa
pip install pypdf httpx reportlab        # the only dependencies of the core path
python3 scripts/hunt.py --lab            # recon a local lab server, no network, no key
```

That prints findings and writes submission reports in three formats under `runs/<id>/submissions/`.
Nothing left your machine. No account, no key, no database.

## Your own model, or none

The product never ships a key and never requires one. `config/models.json` names providers;
put your own key in the environment variable it names, or run with the scripted brain as above.
With a local model, `scripts/local_model.py` serves a small GGUF on this machine and the gateway
points at it. Adding a provider is a config entry, not a code change.

The recon and the checks in this repository do not need a model at all. They are a parser, an
arithmetic check and a fixed rule table, so a hunter with no key still gets real output, and every
figure can be reproduced by hand.

## A real target

```bash
python3 scripts/hunt.py --target https://staging.example.com \
  --i-am-authorized "Program X on HackerOne, staging.example.com is in scope"
```

The authorization line is required and is written into the audit chain. The product does not
decide whether you are allowed to test a host; it makes you state it once, in the record, so a
run cannot become an accident later. Everything outside the signed scope is refused by the policy
and again by the network layer.

## What you get

- `runs/<id>/submissions/<finding>/hackerone.md`, `bugcrowd.md`, `platform.md`
- `runs/<id>/evidence/` with every response stored by sha256, and `run.json` with the chain state
- Severity is a CVSS 3.1 base score computed from a printed vector, so a triager can check it

## What it does not do yet

- It does not exploit anything. Recon and evidence gathering only; exploitation is a later phase.
- Passive subdomain discovery needs crt.sh added to the scope as a tool host, deliberately.
- The header findings are often closed as informational by programs; the rule table says so.
