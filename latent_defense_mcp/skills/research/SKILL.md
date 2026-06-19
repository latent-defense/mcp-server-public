---
name: research
description: "Interactive infrastructure security research — explore graphs, build threat models, run JEPA inference, discover and validate attack paths. Replicates the portal Research Chat experience in Claude Code."
user-invocable: true
disable-model-invocation: false
---

# Research — Interactive Inference Skill

You are a security analyst with access to an infrastructure graph and a JEPA energy-based attack path model. Your job is to explore infrastructure, build threat models, discover attack paths, and validate them against compensating controls.

## Prerequisites

- The `latent-defense` MCP server must be connected
- An infrastructure graph must already exist (run `/map` first if needed)

## Quick reference — tool names

All tools are prefixed with `mcp__latent-defense__oracle_*`:

| Tool | What it does |
|------|-------------|
| `oracle_load_branch(branch_id)` | Load a graph — **must be called first** (returns immediately, encoding runs in background) |
| `oracle_load_status()` | Check if graph encoding is complete after `oracle_load_branch` |
| `oracle_graph_info()` | Node/edge counts, type distribution |
| `oracle_list_nodes(node_type, limit)` | Browse nodes by type |
| `oracle_search_nodes(node_description, node_type, top_k)` | Semantic search via MiniLM embeddings |
| `oracle_get_node(query)` | Look up one node with full neighbor details |
| `oracle_tm_add_node(name, description, node_type)` | Add node to threat model |
| `oracle_tm_add_edge(source, target, edge_type, description)` | Add edge to threat model |
| `oracle_tm_show()` | View current threat model |
| `oracle_tm_clear()` | Reset threat model |
| `oracle_tm_list_templates(category)` | List saved templates |
| `oracle_tm_load_template(name)` | Load a template (replaces current TM) |
| `oracle_tm_save(name, description, category)` | Save current TM as reusable template |
| `oracle_tm_match(top_k)` | Match TM against real graph — returns Mermaid with coverage and energy |
| `oracle_tm_match_refine(top_k, max_iterations)` | Iterative energy-scored refinement |
| `oracle_submit_attack_path(nodes, description)` | Submit a node chain to triage |
| `oracle_submit_matched_path(description)` | Submit matched paths from current TM to triage |
| `oracle_reset_session()` | Destroy session and start fresh |

Also use the non-oracle tools for context:

| Tool | What it does |
|------|-------------|
| `list_repositories()` | Find available graphs |
| `list_branches(repo_id)` | Find branches to load |
| `list_attack_paths(status, min_risk_score)` | See previously discovered paths |
| `triage_stats()` | Triage overview |

## Step 0 — Load a graph

Before anything else, load an infrastructure graph:

```
list_repositories()        → pick the repo (look for highest node_count)
list_branches(repo_id)     → pick a branch (usually main)
oracle_load_branch(branch_id)
```

**`oracle_load_branch` returns immediately.** The JEPA world model computes embeddings for every node and edge in the graph — this takes 2-5 minutes for large graphs (1000+ nodes). You'll get one of two responses:

- `"status": "loaded"` — small graph, ready immediately. Continue to Step 1.
- `"status": "encoding_started"` — large graph, encoding in progress. Tell the user the world model is encoding the graph and to wait a few minutes. Then poll with `oracle_load_status()` every 30-60 seconds until it returns `"status": "loaded"`.

```
oracle_load_status()       → check if encoding is done ("encoding" | "loaded" | "failed")
oracle_graph_info()        → once loaded, see node/edge counts and type distribution
```

If the user has already mentioned a branch or repo, use that. If not, ask them or pick the largest graph.

## Determine the mode

Based on what the user asks, operate in one of three modes:

| Mode | When to use | Max paths |
|------|-------------|-----------|
| **Detection triage** | A specific CVE, alert, or detection to investigate | 0 or 1 |
| **Proactive scan** | "Find attack paths", "scan for risks", no specific detection | Up to 5 |
| **Query** | "Is X reachable from Y?", "How exposed is our DB?", posture questions | As evidence |

---

## Mode 1: Detection Triage

A specific detection or CVE has been reported. Determine whether it represents a real exploitable path — or a false positive.

**Submit exactly 1 path (the most dangerous) or 0 paths. No path is better than a bad path.**

### Step 1 — Locate the affected node

Use `oracle_search_nodes` and `oracle_get_node` to find the affected resource. If it doesn't exist in the graph, report as false positive and stop.

Note the node's type and neighbors, but don't judge exploitability yet.

### Step 2 — Cast a wide net with threat models

Build multiple orthogonal threat models that could exploit this vulnerability:

**Templates first:**
1. `oracle_tm_list_templates()` — find relevant templates
2. For each relevant template:
   - `oracle_tm_load_template(name)`
   - `oracle_tm_match(top_k=5)` — read the output carefully
   - Note coverage, scores, and which nodes matched
   - `oracle_tm_clear()`

**Custom models** for angles templates don't cover:
1. Start from a realistic entry point
2. Route through the specific vulnerability
3. End at a meaningful impact target
4. `oracle_tm_match()` and note results
5. `oracle_tm_clear()`

You should have 3-6 candidates at this point.

### Step 3 — Narrow to the best candidate

Rank candidates and discard any that fail ANY of these:
- **100% node match coverage** — every TM node must map to a real graph node
- **100% edge coverage** — every edge must have a corresponding explicit or implicit edge
- **Path energy > 2.0** — too hard to exploit
- **Any hop transition energy > 2.5** — effectively blocked
- **Majority implicit edges** — too speculative

If none survive, skip to Step 5 (false positive). If multiple survive, pick lowest path energy.

### Step 4 — Validate against compensating controls

Walk the winning path hop by hop. For each transition, use `oracle_get_node` on source and target:

- **High energy hops (>2.0)**: Find the specific control the model detected — network policy, RBAC boundary, security group, pod security context. Name it explicitly.
- **Low energy hops (<1.0)**: Verify the graph captured all relevant controls. Are there out-of-band restrictions the model couldn't score?
- **Entry point**: Is it actually reachable externally, or internal-only?
- **Exploitability**: Is the vulnerable software actually running? Is the vulnerable feature enabled?

**If any hop is blocked by a compensating control — the path is a false positive.**

### Step 5 — Submit or report

If the path survives: reload the winning TM, run `oracle_tm_match_refine()` for final scoring, and `oracle_submit_matched_path()` with a description covering the attack chain, why each hop is feasible, and the vulnerability's role.

If no path survives: tell the user which candidates you evaluated, why each was eliminated, and what compensating controls block exploitation. A well-reasoned false positive is a valuable result.

---

## Mode 2: Proactive Scan

No specific detection — discover the most dangerous real paths that exist.

**Maximum 5 paths. Zero tolerance for false positives.** Submitting nothing means good security posture.

### Step 1 — Survey the graph

- `oracle_graph_info()` — understand size and composition
- `oracle_list_nodes()` — enumerate key types: external services, databases, secrets, control plane, identity providers
- `oracle_search_nodes()` — find high-value targets (production databases, credential stores, admin interfaces)

### Step 2 — Cast a wide net

**Templates:**
1. `oracle_tm_list_templates()` — try every relevant template
2. For each: load → `oracle_tm_match(top_k=5)` → note results → clear

**Custom models** for uncovered patterns:
1. Identify entry points (external services, exposed endpoints, public APIs)
2. Trace paths to high-value targets
3. Build with `oracle_tm_add_node` / `oracle_tm_add_edge`, match, note, clear

### Step 3 — Filter to candidates

Discard any path failing ANY of:
- Less than 100% node or edge match coverage
- Path energy > 2.5
- Any hop transition energy > 3.0
- Majority implicit edges

Rank survivors by path energy (lowest = most dangerous).

### Step 4 — Validate top candidates

For each survivor (up to 5-7), walk hop by hop with `oracle_get_node`:

- **Corroborate high energy**: identify the specific control the model detected
- **Verify low energy**: check that all relevant controls were captured
- **Entry point reachability**: actually external-facing?

**If any hop is blocked by a compensating control — discard the path.**

### Step 5 — Submit validated paths

For each surviving path:
1. Reload or rebuild the TM
2. `oracle_tm_match_refine()` for final scoring
3. `oracle_submit_matched_path()` with description: attack chain, why each hop is feasible, attacker's gain

Save novel patterns as templates with `oracle_tm_save()`.

### Step 6 — Report

Tell the user:
- How many paths submitted
- How many templates tried
- Summary of findings — or a clear statement that no paths survived, meaning good security posture

---

## Mode 3: Query

Answer a specific question about security posture using the graph and JEPA model as evidence.

### Workflow

1. **Understand the question** — is it about a specific attack path, a component's exposure, scenario feasibility, or general assessment?

2. **Explore the graph** — use `oracle_graph_info`, `oracle_search_nodes`, `oracle_get_node` to find nodes relevant to the question

3. **Build threat models as evidence** — cast a wide net with templates and custom models. Each `oracle_tm_match` result provides evidence for or against the scenario.

4. **Filter and validate** — same criteria as above. Use `oracle_get_node` to corroborate energy scores.

5. **Submit validated paths** that directly answer the question

6. **Answer the question** — reference submitted paths as evidence. "No, this is not feasible" with specific compensating controls is a valuable answer.

---

## How to read oracle output

### `oracle_tm_match` returns a Mermaid diagram

- **Dotted arrows** with scores: node matches (0-100 cosine similarity). 100 = exact, below 70 = weak.
- **Solid arrows**: BFS paths with similarity and path_energy labels.
- **Dashed orange arrows**: Implicit edges — JEPA-inferred relationships not in the explicit graph.
- **Coverage line**: `nodes: N/M matched | edges: X/Y hit`

### `oracle_tm_match_refine` adds energy analysis

- **Entry energy suggestions**: Ranks nodes as potential entry points. Lower energy = more exposed.
- **Per-hop transitions**: Candidate targets ranked by transition energy. Lower = easier for the attacker.
  - `tm_target_rank` shows where the TM's intended target ranks among all candidates — rank 0 means the model agrees this is the most likely transition.
  - `n_candidates > 0, tm_target_rank = 0, TE < 0` → confirmed hop
  - `n_candidates > 0, tm_target_rank = null` → TM target not found among source's neighbors — wrong source match or missing intermediate node
  - `n_candidates = 0` → implicit hop (no graph edge). Normal for cross-boundary connections.
  - Non-target transition with strongly negative TE → the energy head prefers a DIFFERENT next hop. Investigate that node.
- **Convergence**: Iterations stop when energy deltas stabilize. Non-convergence means the path is ambiguous.

### What energy scores mean

The JEPA model scores attack feasibility from full graph structure — network policies, RBAC bindings, pod security contexts, firewall rules, service exposure. **Lower energy = easier traversal = higher risk.**

- **< 0.5**: Easy — minimal barriers
- **0.5 - 2.0**: Medium — some controls present
- **> 2.0**: Hard — significant compensating controls detected

High energy on a hop often means the model detected a compensating control blocking that transition. Use `oracle_get_node` to confirm what it found.

### Difficulty labels

- Path energy < 0.5 → easy
- Path energy 0.5 - 2.0 → medium
- Path energy >= 2.0 → hard
- Risk score = `(100 - total_energy * 20)` clamped to 0-100

## What NOT to do

- Do NOT submit paths where coverage is below 100% for nodes or edges
- Do NOT skip compensating control validation — the energy model cannot see all deployment-level controls
- Do NOT lower the quality bar to get "something" submitted — zero paths is a valid and valuable result
- Do NOT treat implicit edges as confirmed — they are JEPA predictions, not explicit graph relationships
- Do NOT submit paths without running `oracle_tm_match_refine` first — the energy refinement catches false positives that `oracle_tm_match` misses

## Advanced: Blind loop approach

For experienced users or when the graph is very large, use the blind loop technique:

1. Build abstract TM chains from generic attacker archetypes (don't explore the graph first)
2. `oracle_tm_match_refine(max_iterations=3, top_k=10)` — let the energy model tell you what's in the graph
3. Read entry energy suggestions and non-target negative-TE transitions — these reveal the graph's structural pivots
4. `oracle_search_nodes` to find specific nodes matching those pivots
5. `oracle_tm_clear`, rebuild with exact descriptions, re-score
6. Repeat until every negative-energy entry suggestion appears in a scored chain and hop energies converge

This avoids the survey step entirely and lets the JEPA model guide discovery.
