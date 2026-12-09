# Agent mode

Approval sits at the engagement, not at each step. One authorization reference,
then the agent works inside the scope until it is done. What keeps that honest is
that the scope is enforced where the packets are, and everything the agent does
lands in the evidence store and the audit chain.

## The loop

```
brain.next_action(transcript)  ->  {tool, args}
        tool runs (http | shell | browser | finding | finish)
        result appended to the transcript, requests recorded as evidence
        brain sees the result and decides again
```

The loop stops when the brain calls `finish` or the step budget runs out. Both
outcomes are written to the audit chain.

## The tools

| Tool | What it does | Where it runs |
| --- | --- | --- |
| `http` | any method, headers, body, cookie jar, TLS, redirect chain | agent process, through the egress gate |
| `shell` | any command | worker, inside a network namespace with no route out |
| `browser` | headless Chrome, DOM returned | worker, same namespace, proxy forced |
| `finding` | record a finding with evidence ids and a literal quote | agent process, evidence rules apply |
| `finish` | stop and summarise | agent process |

## The boundary

`egress.Egress` is the only code that opens a socket to a target. It takes a
scope decision on the URL and on the resolved address, connects to the address it
validated, paces the host, counts the budget, and writes an audit entry for every
allow and every refusal.

The worker is where an agent could go wrong, so it gets nothing:

- its own user and network namespace (`unshare -rn`), loopback only;
- no resolver, so it cannot resolve a name even if it found a route;
- one loopback port, a shim that forwards to the egress proxy over a unix socket;
- if the shim dies, the worker has no network at all: closed, not open.

Tested on the live engagement: a direct IP with no proxy fails, DNS fails, an
out-of-scope host gets `403 Forbidden` from the proxy with the reason in the
audit log, and Chrome's own background requests (fonts, update servers) were
refused 19 times.

## Brains

`ModelBrain` sends the recent transcript and the tool schema to a local model and
parses one JSON action back. `PolicyBrain` is a deterministic, result-driven
policy for machines without a model: it queues the pages it can reach, plans
probes from what it read, and records findings it can quote. The transcript says
which brain drove the run, and the report prints it.

## What this does not do

- No credential attacks, brute force, or destructive writes. The method list is
  explicit in the engagement and the egress gate enforces it.
- No bypass of the boundary: there is no flag that runs a tool outside the
  namespace or a request outside the gate.
- No silent autonomy: every step, tool argument, status and refusal is in the
  transcript and the hash chain.

### Running with a local model on the box

Nothing is installed by default. The steps below were run on a single-core
machine, CPU only, and are what produced the model-driven report:

```bash
# llama.cpp server binary (CPU build) and a small instruct model, both local
curl -sL -o llama.tar.gz https://github.com/ggml-org/llama.cpp/releases/download/b13107/llama-b13107-bin-ubuntu-x64.tar.gz
tar xzf llama.tar.gz -C /opt/llama
curl -sL -o qwen15.gguf https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf

/opt/llama/llama-b13107/llama-server -m qwen15.gguf --host 127.0.0.1 --port 8099 \
    -c 4096 -t 2 -n 256 --parallel 1 --alias scopeproof-qwen2.5-1.5b &

python3 -m scopeproof agent --engagement engagement.json --seed https://example.test/ \
    --brain model --model-backend openai --model-url http://127.0.0.1:8099/v1 \
    --model scopeproof-qwen2.5-1.5b --model-context-chars 1500 --max-steps 6 \
    --task "check the authorized site for missing security headers"
```

`--model-context-chars` caps how much of the step history the model is shown.
On one core a 1.5B Q4 model costs about 12 seconds per step, so keep the budget
small; a larger box allows more steps and more context. The adapter refuses any
endpoint that is not on this machine unless `--allow-remote-model` is passed, so
target data stays on the box.

Measured on 1 core, Qwen2.5-1.5B-Instruct Q4_K_M (1.1 GB), 6 steps: 75 s wall
clock, 6 requests, 0 refusals, 4 findings, stopped at the step budget. The same
engagement under `PolicyBrain` ran 16 steps and reached the deeper paths. A 0.5B
model was tried first and is too small: it copied the placeholder strings out of
the tool schema (`"command": "shell command"`, `"timeout": "seconds"`) instead of
filling them in. The 1.5B model stays on the seed page and repeats the same
request with near-identical reasons; it does not yet turn a result into a new
hypothesis. That is a model-capability limit, not a boundary limit, and it is why
the report prints the reason for each step.
