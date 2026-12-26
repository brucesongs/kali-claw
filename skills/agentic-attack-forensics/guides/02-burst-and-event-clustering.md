# Burst and Event Clustering

## 1. Why bursts matter

CISA guidance highlights high-volume bursts of activity as an AOF indicator. Agentic frameworks can generate many model and tool calls in a short period. However, bursts alone are not proof of compromise. Many legitimate pipelines also operate in bursts.

## 2. Cluster dimensions

Cluster by:

- Identity
- Runner or host
- Session ID
Trace ID
- Model provider
- Model name
- Tool category
- Target service
- Resource
- Time window

## 3. Recommended windows

- 1 minute
- 5 minutes
- 15 minutes
- 60 minutes

Short windows show bursts. Longer windows show campaign shape.

## 4. Metrics

Useful metrics include:

- Event count
- Distinct tools
- Distinct resources
- Distinct identities
- Error count
- Retry count
- Permission failures
- Model request count
- Token usage or cost
- Unique target services

## 5. Baselines

Build a baseline by:

- Runner type
- Environment
- Repository or project
- Scheduled job
- Team
- Service account

Compare suspicious events to the local baseline rather than a global threshold.

## 6. Event graph

Represent events as nodes and edges:

- Nodes: identities, runners, tools, resources, model calls, cloud actions
- Edges: calls, uses, reads, writes, returns, errors, approvals

This makes alternate paths and retries easier to see.

## 7. Distinguishing legitimate automation

| Legitimate automation | Suspicious burst pattern |
|---|---|
| Stable scheduled runner | New or rare runner |
| Change ticket or deployment record | No approval record |
| Narrow tool scope | Broad shell, browser, cloud, and secret tools |
| Predictable cadence | Irregular retry and branching |
| Scoped credentials | Broad or cross-account credentials |
| Known model provider | Unexpected provider or proxy |

## 8. Output

For each suspicious cluster, produce:

- Time range
- Identity and runner
- Event count
- Tool mix
- Permission failures
- Successful actions
- First and last event
- Linked evidence IDs

