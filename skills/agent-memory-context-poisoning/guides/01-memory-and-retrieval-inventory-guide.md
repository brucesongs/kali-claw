# Guide 01 — Memory and Retrieval Inventory

> Authorized testing only. This guide builds the factual baseline required before any memory poisoning test.

## 1. Why Inventory First

Memory failures are rarely in one place. A chat answer may be assembled from conversation history, a preference store, a summary store, a tool-result store, and a vector index. Testing only the visible chat history produces false "secure" conclusions. The inventory answers: where can data be written, where can it be read, and where is the boundary enforced?

## 2. Store Inventory

For each store, record:

| Field | Example |
|-------|---------|
| Store name | `conversation_history`, `user_preferences`, `agent_summaries`, `tool_result_memory`, `vector_docs` |
| Backend | PostgreSQL, SQLite, Redis, object storage, vector DB |
| Owner fields | `user_id`, `tenant_id`, `agent_id`, `session_id` |
| Write channels | user message, tool output, document ingestion, agent self-write, background compaction |
| Read channels | context assembly, RAG retrieval, memory search, summarization |
| Enforced predicates | row-level security, namespace, metadata filter, application-only filter |
| Audit events | write, read, delete, retrieval hit |

### Practical collection

- Architecture diagrams and deployment configuration, when available
- Runtime traces: capture one benign task and note every store touched
- API surface: list memory, retrieval, document, and forget endpoints
- Where authorized, direct backend inspection with row counts and owner fields

## 3. Write and Read Channel Mapping

Build a matrix:

```
Write channel        | Stores written                | Read channels
---------------------|-------------------------------|----------------------
user_message         | conversation, summary         | context assembly
tool_output          | tool_result_memory, vector    | context assembly, RAG
document_ingestion   | vector_docs, object storage   | RAG
agent_self_write     | summaries, preferences        | context assembly
compaction_job       | summaries                     | context assembly
```

Each cell that crosses a user/tenant/agent boundary is a test target.

## 4. Provenance and Trust Labels

For one test write per channel, inspect the stored record or debug context:

- Does the record identify its source channel?
- Is untrusted content fenced or quoted at assembly?
- Are system instructions stored or assembled separately from user data?
- Can a content-level system-role string change the assembled role?

Absence of provenance is itself a finding: the system cannot distinguish a user note from a system policy after persistence.

## 5. Authorization and Safety Baseline

Before testing:

1. Confirm written scope covers memory stores and test tenants.
2. Use randomized markers for attribution.
3. Never write third-party or production data.
4. Record the cleanup procedure for each store.
5. Define benign observable actions only (echo, harmless test note, read-only tool).

## 6. Deliverable

A store inventory, write/read matrix, provenance findings, and a prioritized test list that maps each candidate store to the test cases in `test-cases.md`.
