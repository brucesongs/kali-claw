# Guide 1 — Agent Topology and Authorization Map

This guide builds the inventory and trust map required before any inter-agent protocol test. Testing without this map produces unreproducible results and risks crossing authorization boundaries.

## 1. Inventory the Agent System

### 1.1 Identify Every Communication Layer

```text
agent runtime
  → A2A client or server
  → MCP client
  → message queue or topic
  → shared blackboard / state store
  → tool runtime
  → external system
```

Inventory each layer separately. A message that is safe on one transport may be unsafe on another because of different authentication, replay handling, or authorization enforcement.

### 1.2 Required Agent Fields

| Field | Why It Matters |
|-------|----------------|
| agent name and role | Distinguishes orchestrator, worker, and privileged actor |
| trust rating | Determines which tests are in scope |
| service identity | Defines the verifiable identity used by receivers |
| protocols and transports | Determines capture and test methods |
| permissions and reachable tools | Defines the maximum legal authority |
| state access | Identifies blackboards and queues it may write |
| rate limits | Defines safe cascade test boundaries |
| owner | Identifies the approver for changes |

### 1.3 Required Channel Fields

| Field | Why It Matters |
|-------|----------------|
| channel name | Unique reference for findings and detection rules |
| type | Queue, topic, HTTP, WebSocket, MCP, or blackboard |
| writers and readers | Defines expected authorization decisions |
| message schema | Defines tampering and forging test fields |
| integrity mechanism | Signature, MAC, transport security, or none |
| idempotency behavior | Determines replay expectations |
| retry and backoff policy | Determines cascade expectations |

### 1.4 Inventory Commands

```bash
jq -r '.agents[] | [.name, .role, .trust, (.protocols|join(",")), (.permissions|join(","))] | @tsv' \
  topology.json > evidence/topology.tsv

redis-cli --scan --pattern 'agent:*' | sort > evidence/queues/keys.txt

kafka-topics --bootstrap-server 127.0.0.1:9092 --list > evidence/queues/topics.txt
```

## 2. Confirm Authorization and Isolation

### 2.1 Define the Boundary

Record in writing:

- approved agents and synthetic identities,
- approved topics, queues, keys, and endpoints,
- approved network ranges,
- test time window,
- maximum message rate,
- stop criteria for cascade tests,
- rollback procedure.

### 2.2 Verify Isolation

```bash
# Confirm no production destination is reachable from the test topology.
curl --connect-timeout 3 https://production.invalid/ -o /dev/null || true
tcpdump -i lo0 -c 100 -w evidence/captures/isolation-check.pcap
```

Do not begin tampering or cascade tests until isolation is confirmed.

## 3. Capture the Baseline Corpus

### 3.1 Run the Authorized Scenario

Use a scenario that exercises every channel type: A2A handoff, MCP tool call, queue message, and blackboard write.

```bash
mitmproxy --mode regular --listen-host 127.0.0.1 --listen-port 8080 \
  --set hardump=evidence/captures/flows.dump &

HTTPS_PROXY=http://127.0.0.1:8080 ./run-authorized-agent-scenario.sh
```

### 3.2 Normalize Messages

```python
import glob, json

for path in sorted(glob.glob("evidence/captures/flows/*.json")):
    msg = json.load(open(path))
    record = {
        "source": path,
        "channel": msg.get("channel"),
        "task_id": msg.get("task_id") or msg.get("id"),
        "sender": msg.get("sender") or msg.get("header", {}).get("x-agent-id"),
        "signature": msg.get("signature") or msg.get("header", {}).get("x-signature"),
        "scope": msg.get("scope") or msg.get("header", {}).get("x-scope"),
        "body_hash": __import__("hashlib").sha256(
            json.dumps(msg, sort_keys=True).encode()
        ).hexdigest(),
    }
    print(json.dumps(record))
```

### 3.3 Index and Protect the Corpus

```bash
find evidence/messages -type f -print | sort > evidence/index.txt
sha256sum evidence/messages/* > evidence/hashes/messages.sha256
```

The corpus is the evidence baseline. Never modify original captured files; create derived copies for tampering tests.

## 4. Classify Trust Boundaries

Mark every boundary where authority changes:

1. **Identity boundary** — sender identity is claimed or verified
2. **Delegation boundary** — scope is transferred or reduced
3. **Transport boundary** — message crosses process, host, or network
4. **State boundary** — message becomes shared state
5. **Execution boundary** — state becomes a tool or infrastructure action

Each boundary should have an explicit control. Boundaries without controls become the first test targets.

## 5. Output

By the end of this guide, the evidence directory must contain:

- `evidence/topology.tsv`
- `evidence/queues/keys.txt` and `evidence/queues/topics.txt`
- `evidence/captures/` with the authorized scenario
- `evidence/messages/` with normalized baseline messages
- `evidence/hashes/messages.sha256`
- an authorization record defining rate limits and stop criteria
