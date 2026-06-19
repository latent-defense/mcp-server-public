"""Latent Defense MCP server — full API access via stdio transport."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from .client import make_client

log = logging.getLogger("latent-defense-mcp")

mcp = FastMCP(
    "Latent Defense",
    instructions=(
        "Infrastructure security platform. Use these tools to explore "
        "infrastructure graphs, trigger mapping scans, run JEPA inference, "
        "triage attack paths, dispatch validation, create remediation tickets, "
        "and build/match threat models with the graph-oracle tm_* tools."
    ),
)

_client = None
_oracle_session: str | None = None


async def _http() -> Any:
    global _client
    if _client is None:
        _client = make_client()
    return _client


async def _get(path: str, **params) -> Any:
    r = await (await _http()).get(path, params=params)
    r.raise_for_status()
    return r.json()


async def _post(path: str, body: dict | None = None) -> Any:
    r = await (await _http()).post(path, json=body or {})
    r.raise_for_status()
    return r.json() if r.content else {"status": "ok"}


async def _patch(path: str, body: dict) -> Any:
    r = await (await _http()).patch(path, json=body)
    r.raise_for_status()
    return r.json()


async def _delete(path: str) -> Any:
    r = await (await _http()).delete(path)
    r.raise_for_status()
    return r.json() if r.content else {"status": "ok"}


# ---------------------------------------------------------------------------
# InfraDB — versioned infrastructure graph
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_repositories() -> str:
    """List all InfraDB repositories."""
    return json.dumps(await _get("/api/infra/repositories"))


@mcp.tool()
async def get_repository(repo_id: str) -> str:
    """Get details for an InfraDB repository."""
    return json.dumps(await _get(f"/api/infra/repositories/{repo_id}"))


@mcp.tool()
async def list_branches(repo_id: str) -> str:
    """List branches in a repository."""
    return json.dumps(await _get(f"/api/infra/repositories/{repo_id}/branches"))


@mcp.tool()
async def get_branch(repo_id: str, branch_id: str) -> str:
    """Get branch details including head commit and graph stats."""
    return json.dumps(await _get(f"/api/infra/repositories/{repo_id}/branches/{branch_id}"))


@mcp.tool()
async def get_graph(branch_id: str) -> str:
    """Get the full materialized graph (nodes + edges) for a branch."""
    return json.dumps(await _get(f"/api/infra/branches/{branch_id}/graph"))


@mcp.tool()
async def list_branch_attack_paths(branch_id: str) -> str:
    """List attack paths stored on a branch in InfraDB (pre-triage, raw JEPA output)."""
    return json.dumps(await _get(f"/api/infra/branches/{branch_id}/attack-paths"))


@mcp.tool()
async def create_branch(repo_id: str, name: str, source_branch_id: str = "") -> str:
    """Create a new branch in a repository.

    Args:
        repo_id: Repository ID.
        name: Branch name.
        source_branch_id: Branch to fork from. If empty, forks from the repo's default branch.
    """
    body: dict[str, Any] = {"name": name}
    if source_branch_id:
        body["source_branch_id"] = source_branch_id
    return json.dumps(await _post(f"/api/infra/repositories/{repo_id}/branches", body))


@mcp.tool()
async def list_commits(branch_id: str, limit: int = 20) -> str:
    """List commits on a branch (newest first)."""
    return json.dumps(await _get(f"/api/infra/branches/{branch_id}/commits", limit=limit))


@mcp.tool()
async def diff_commits(commit_a_id: str, commit_b_id: str) -> str:
    """Diff two commits — shows added/removed/modified nodes and edges."""
    return json.dumps(await _get(f"/api/infra/commits/{commit_a_id}/diff/{commit_b_id}"))


@mcp.tool()
async def search_nodes(repo_id: str, query: str) -> str:
    """Search nodes in a repository by text query."""
    return json.dumps(await _get(f"/api/infra/repositories/{repo_id}/search-nodes", query=query))


@mcp.tool()
async def infra_stats() -> str:
    """Get InfraDB stats (repo count, total nodes/edges, storage)."""
    return json.dumps(await _get("/api/infra/stats"))


# ---------------------------------------------------------------------------
# Map-trigger — scanning and webhook dispatch
# ---------------------------------------------------------------------------


@mcp.tool()
async def trigger_scan(
    description: str,
    credentials_profile: str = "default",
    cloud_accounts: str = "[]",
    repositories: str = "[]",
    domains: str = "[]",
) -> str:
    """Trigger a manual infrastructure mapping scan.

    Args:
        description: What to scan and why.
        credentials_profile: Credential profile to use (default: "default").
        cloud_accounts: JSON array of {"provider", "account_id", "regions"} objects.
        repositories: JSON array of repo URL strings.
        domains: JSON array of domain strings.
    """
    scope = {}
    if cloud_accounts != "[]":
        scope["cloud_accounts"] = json.loads(cloud_accounts)
    if repositories != "[]":
        scope["repositories"] = json.loads(repositories)
    if domains != "[]":
        scope["domains"] = json.loads(domains)
    return json.dumps(await _post("/api/triggers/manual", {
        "description": description,
        "scope": scope,
        "credentials_profile": credentials_profile,
    }))


@mcp.tool()
async def list_trigger_events(limit: int = 20) -> str:
    """List recent trigger events (scans, webhooks)."""
    return json.dumps(await _get("/api/triggers/events", limit=limit))


@mcp.tool()
async def trigger_stats() -> str:
    """Get trigger service stats (active runs, rate limiting, failures)."""
    return json.dumps(await _get("/api/triggers/stats"))


@mcp.tool()
async def list_scan_schedules() -> str:
    """List all scan schedules (cron-based recurring mapping runs)."""
    return json.dumps(await _get("/api/triggers/schedules"))


@mcp.tool()
async def run_scan_schedule(schedule_id: str) -> str:
    """Manually trigger a scan schedule to run now."""
    return json.dumps(await _post(f"/api/triggers/schedules/{schedule_id}/run"))


@mcp.tool()
async def get_trigger_event(event_id: str) -> str:
    """Get details of a specific trigger event."""
    return json.dumps(await _get(f"/api/triggers/events/{event_id}"))


@mcp.tool()
async def get_mapping_run(run_id: str) -> str:
    """Get status and details of a mapping run."""
    return json.dumps(await _get(f"/api/map/map/{run_id}"))


@mcp.tool()
async def list_mapping_runs(limit: int = 20) -> str:
    """List recent mapping runs with status, trigger type, and graph stats."""
    return json.dumps(await _get("/api/map/runs", limit=limit))


# ---------------------------------------------------------------------------
# Mapper — direct mapping run creation (bypasses map-trigger)
# ---------------------------------------------------------------------------


@mcp.tool()
async def create_mapping_run(
    description: str,
    repositories: str = "[]",
    cloud_accounts: str = "[]",
    kubernetes_clusters: str = "[]",
    domains: str = "[]",
    web_endpoints: str = "[]",
    cidrs: str = "[]",
    exclude_patterns: str = "[]",
    credentials_profile: str = "default",
    model: str = "claude-sonnet-4-6",
    dry_run: bool = False,
) -> str:
    """Create a mapping run directly on the mapper, bypassing map-trigger.

    Use this instead of trigger_scan when you need full control over scope
    or when map-trigger is returning errors.

    Args:
        description: What to map and why.
        repositories: JSON array of repository URL strings.
        cloud_accounts: JSON array of {"provider", "account_id", "regions"} objects.
        kubernetes_clusters: JSON array of kubeconfig context strings.
        domains: JSON array of domain strings to probe.
        web_endpoints: JSON array of web endpoint URLs to probe.
        cidrs: JSON array of CIDR strings to probe.
        exclude_patterns: JSON array of glob patterns to exclude.
        credentials_profile: Credential broker profile (default: "default").
        model: LLM model for mapping agents (default: "claude-sonnet-4-6").
        dry_run: If true, validate the request without executing.
    """
    scope: dict[str, Any] = {}
    for key, val in [
        ("repositories", repositories),
        ("cloud_accounts", cloud_accounts),
        ("kubernetes_clusters", kubernetes_clusters),
        ("domains", domains),
        ("web_endpoints", web_endpoints),
        ("cidrs", cidrs),
        ("exclude_patterns", exclude_patterns),
    ]:
        parsed = json.loads(val) if isinstance(val, str) else val
        if parsed:
            scope[key] = parsed

    body = {
        "trigger": {
            "type": "manual",
            "description": description,
            "scope": scope,
        },
        "credentials_profile": credentials_profile,
        "model": model,
        "dry_run": dry_run,
    }
    return json.dumps(await _post("/api/map/map", body))


@mcp.tool()
async def list_mapping_agents(run_id: str) -> str:
    """List agents spawned by a mapping run (planner, modality agents, etc.)."""
    return json.dumps(await _get(f"/api/map/map/{run_id}/agents"))


@mcp.tool()
async def cancel_mapping_run(run_id: str) -> str:
    """Cancel a running mapping run."""
    return json.dumps(await _post(f"/api/map/map/{run_id}/cancel"))


# ---------------------------------------------------------------------------
# Inference-trigger — JEPA inference runs and detection ingestion
# ---------------------------------------------------------------------------


@mcp.tool()
async def run_inference(branch_id: str) -> str:
    """Trigger a JEPA inference run on a branch to discover attack paths."""
    return json.dumps(await _post("/api/inference/run", {"branch_id": branch_id}))


@mcp.tool()
async def list_inference_runs(limit: int = 20) -> str:
    """List recent JEPA inference runs."""
    return json.dumps(await _get("/api/inference/runs", limit=limit))


@mcp.tool()
async def get_inference_run(run_id: str) -> str:
    """Get status and results of an inference run."""
    return json.dumps(await _get(f"/api/inference/runs/{run_id}"))


@mcp.tool()
async def ingest_detection(
    source: str,
    severity: str,
    affected_resource_type: str,
    affected_resource_id: str,
    title: str = "",
    cve: str = "",
) -> str:
    """Ingest a security detection from an external tool (scanner, SIEM, etc.).

    Args:
        source: Detection source (e.g. "vulnerability_scanner", "config_audit").
        severity: One of "critical", "high", "medium", "low", "info".
        affected_resource_type: Resource type (e.g. "ec2_instance", "pod").
        affected_resource_id: Resource identifier.
        title: Detection title.
        cve: CVE identifier if applicable.
    """
    body: dict[str, Any] = {
        "source": source,
        "severity": severity,
        "affected_resource": {
            "type": affected_resource_type,
            "identifier": affected_resource_id,
        },
    }
    if title:
        body["title"] = title
    if cve:
        body["cve"] = cve
    return json.dumps(await _post("/api/detections/ingest", body))


# ---------------------------------------------------------------------------
# Inference-trigger — JEPA schedule management
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_inference_schedules() -> str:
    """List all JEPA inference schedules."""
    return json.dumps(await _get("/api/inference-schedules/"))


@mcp.tool()
async def create_inference_schedule(
    name: str,
    cron: str,
    branch_labels: str = "[]",
    all_branches: bool = False,
) -> str:
    """Create a recurring JEPA inference schedule.

    Args:
        name: Schedule name.
        cron: Cron expression (e.g. "0 2 * * *" for 2 AM daily).
        branch_labels: JSON array of branch label strings to target. Ignored if all_branches is true.
        all_branches: Run on all branches if true.
    """
    body: dict[str, Any] = {"name": name, "cron": cron, "all_branches": all_branches}
    if branch_labels != "[]":
        body["branch_labels"] = json.loads(branch_labels)
    return json.dumps(await _post("/api/inference-schedules/", body))


@mcp.tool()
async def delete_inference_schedule(schedule_id: str) -> str:
    """Delete a JEPA inference schedule."""
    return json.dumps(await _delete(f"/api/inference-schedules/{schedule_id}"))


# ---------------------------------------------------------------------------
# Triage — attack path lifecycle
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_attack_paths(
    status: str = "",
    min_risk_score: float = 0,
    limit: int = 20,
    offset: int = 0,
) -> str:
    """List attack paths, optionally filtered by status or risk score.

    Status values: new, acknowledged, validating, validated, escalated, ticketed, closed.
    """
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    if min_risk_score > 0:
        params["min_risk_score"] = min_risk_score
    return json.dumps(await _get("/api/triage/paths", **params))


@mcp.tool()
async def get_attack_path(path_id: str) -> str:
    """Get full details of an attack path including steps, MITRE mappings, and risk score."""
    return json.dumps(await _get(f"/api/triage/paths/{path_id}"))


@mcp.tool()
async def update_path_status(path_id: str, status: str, reason: str = "") -> str:
    """Update an attack path's triage status.

    Args:
        path_id: Attack path ID.
        status: Target status (acknowledged, closed, etc.).
        reason: Optional reason for the status change.
    """
    body: dict[str, Any] = {"status": status}
    if reason:
        body["reason"] = reason
    return json.dumps(await _patch(f"/api/triage/paths/{path_id}/status", body))


@mcp.tool()
async def validate_path(path_id: str) -> str:
    """Dispatch an attack path for sandbox validation (Parser → Exploit → Grader)."""
    return json.dumps(await _post(f"/api/triage/paths/{path_id}/validate"))


@mcp.tool()
async def escalate_path(path_id: str) -> str:
    """Escalate a validated attack path to the ticketing system."""
    return json.dumps(await _post(f"/api/triage/paths/{path_id}/escalate"))


@mcp.tool()
async def triage_stats(repository_id: str = "") -> str:
    """Get triage statistics (counts by status, severity, repository)."""
    params = {}
    if repository_id:
        params["repository_id"] = repository_id
    return json.dumps(await _get("/api/triage/stats", **params))


# ---------------------------------------------------------------------------
# Triage — webhook management
# ---------------------------------------------------------------------------


@mcp.tool()
async def register_webhook(
    url: str,
    events: str,
    template: str = "",
    secret: str = "",
    headers: str = "{}",
) -> str:
    """Register a triage webhook to receive notifications on attack path events.

    Args:
        url: Webhook endpoint URL.
        events: JSON array of event types (e.g. '["new_path", "status_change", "validated"]').
        template: Optional Jinja2 template for the POST body. Variables: path, event, timestamp.
        secret: Optional HMAC-SHA256 secret for request signing.
        headers: Optional JSON object of extra headers to send.
    """
    body: dict[str, Any] = {"url": url, "events": json.loads(events)}
    if template:
        body["template"] = template
    if secret:
        body["secret"] = secret
    if headers != "{}":
        body["headers"] = json.loads(headers)
    return json.dumps(await _post("/api/triage/webhooks", body))


@mcp.tool()
async def list_webhooks() -> str:
    """List all registered triage webhooks."""
    return json.dumps(await _get("/api/triage/webhooks"))


@mcp.tool()
async def delete_webhook(webhook_id: str) -> str:
    """Delete a triage webhook."""
    return json.dumps(await _delete(f"/api/triage/webhooks/{webhook_id}"))


# ---------------------------------------------------------------------------
# Validator — sandbox exploit validation
# ---------------------------------------------------------------------------


@mcp.tool()
async def get_validation_status(run_id: str) -> str:
    """Get the status of a validation run (step counts, progress)."""
    return json.dumps(await _get(f"/validator-api/validate/{run_id}"))


# ---------------------------------------------------------------------------
# Ticketing — remediation tickets
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_tickets(status: str = "", limit: int = 20) -> str:
    """List remediation tickets."""
    params: dict[str, Any] = {"limit": limit}
    if status:
        params["status"] = status
    return json.dumps(await _get("/api/tickets", **params))


@mcp.tool()
async def get_ticket(ticket_id: str) -> str:
    """Get remediation ticket details."""
    return json.dumps(await _get(f"/api/tickets/{ticket_id}"))


@mcp.tool()
async def ticket_stats() -> str:
    """Get aggregate ticket statistics (counts by status, provider, and outcome)."""
    return json.dumps(await _get("/api/tickets/stats"))


@mcp.tool()
async def create_remediation_ticket(
    path_id: str,
    repository_id: str,
    branch_id: str,
    entry_node: str,
    target_node: str,
    steps: str = "[]",
    step_count: int = 0,
    risk_score: float = 0.0,
    mitre_techniques: str = "[]",
    difficulty: str = "medium",
    source: str = "",
    validation_verdict: str = "",
) -> str:
    """Create a remediation ticket for an attack path and start two-step remediation.

    Creates the upstream ticket on the active provider immediately (~seconds), then
    runs the LLM+JEPA remediation loop in the background and updates the ticket. Poll
    get_ticket_steps for per-iteration progress. Provider-agnostic: the ticket lands on
    whichever provider is currently active (see get_ticket_provider).

    Args:
        path_id: Attack path ID (from triage / validation tools).
        repository_id: InfraDB repository ID the path belongs to.
        branch_id: InfraDB branch ID.
        entry_node: Path entry node ID.
        target_node: Path target node ID.
        steps: JSON array of path-step objects (source_node/target_node/...).
        step_count: Number of steps in the path.
        risk_score: Path risk score (0.0-1.0).
        mitre_techniques: JSON array of MITRE ATT&CK technique IDs.
        difficulty: Path difficulty ("low"/"medium"/"high").
        source: Optional origin tag for the ticket.
        validation_verdict: Optional JSON object with the validation verdict.
    """
    body: dict[str, Any] = {
        "path_id": path_id,
        "repository_id": repository_id,
        "branch_id": branch_id,
        "entry_node": entry_node,
        "target_node": target_node,
        "step_count": step_count,
        "risk_score": risk_score,
        "difficulty": difficulty,
    }
    if steps != "[]":
        body["steps"] = json.loads(steps)
    if mitre_techniques != "[]":
        body["mitre_techniques"] = json.loads(mitre_techniques)
    if source:
        body["source"] = source
    if validation_verdict:
        body["validation_verdict"] = json.loads(validation_verdict)
    return json.dumps(await _post("/api/tickets/remediate", body))


@mcp.tool()
async def get_ticket_steps(ticket_id: str) -> str:
    """Get per-iteration remediation steps/progress for a ticket."""
    return json.dumps(await _get(f"/api/tickets/{ticket_id}/steps"))


@mcp.tool()
async def update_ticket_status(ticket_id: str, status: str) -> str:
    """Update a ticket's status.

    Args:
        ticket_id: Ticket ID.
        status: New status. One of: pending, analyzing, remediating, verifying,
            creating_ticket, created, failed.
    """
    return json.dumps(
        await _patch(f"/api/tickets/{ticket_id}/status", {"status": status})
    )


@mcp.tool()
async def sync_ticket(ticket_id: str) -> str:
    """Force a one-off sync of a ticket's status from its upstream provider."""
    return json.dumps(await _post(f"/api/tickets/{ticket_id}/sync"))


@mcp.tool()
async def retry_ticket(ticket_id: str) -> str:
    """Re-run remediation from a failed ticket."""
    return json.dumps(await _post(f"/api/tickets/{ticket_id}/retry"))


# ---------------------------------------------------------------------------
# Ticketing — provider configuration (provider-agnostic; admin via gateway)
# ---------------------------------------------------------------------------


@mcp.tool()
async def get_ticket_provider() -> str:
    """Get the active ticketing provider and all configured providers with verification state."""
    return json.dumps(await _get("/api/tickets/provider"))


@mcp.tool()
async def configure_ticket_provider(
    provider: str,
    config: str = "{}",
    secret_keys: str = "",
    set_active: bool = True,
) -> str:
    """Register or update a ticketing provider configuration.

    One tool configures any supported provider (jira, linear, github, servicenow,
    pagerduty, airtable, asana, custom) — the REST surface is provider-agnostic.
    Secrets must be written out-of-band via the credential broker; pass secret_keys
    to point at which Secret key holds each credential. Do NOT pass raw secret values.

    Args:
        provider: Provider name (jira, linear, github, servicenow, pagerduty, airtable, asana, custom).
        config: JSON object with provider-specific non-secret config (base_url, project, etc.).
        secret_keys: Optional JSON object mapping credential roles to Secret keys.
        set_active: Make this the active provider after configuring (default true).
    """
    body: dict[str, Any] = {"provider": provider, "set_active": set_active}
    if config != "{}":
        body["config"] = json.loads(config)
    if secret_keys:
        body["secret_keys"] = json.loads(secret_keys)
    return json.dumps(await _post("/api/tickets/provider/configure", body))


@mcp.tool()
async def test_ticket_provider(provider: str = "", config: str = "") -> str:
    """Test a ticketing provider's auth without making it active.

    Args:
        provider: Provider name to test. Leave empty to test the currently-configured provider.
        config: Optional JSON object with config overrides to test.
    """
    body: dict[str, Any] = {}
    if provider:
        body["provider"] = provider
    if config:
        body["config"] = json.loads(config)
    return json.dumps(await _post("/api/tickets/provider/test", body))


@mcp.tool()
async def set_active_ticket_provider(provider: str) -> str:
    """Switch the active ticketing provider to an already-configured provider."""
    return json.dumps(
        await _post("/api/tickets/provider/active", {"provider": provider})
    )


@mcp.tool()
async def remove_ticket_provider(provider: str) -> str:
    """Remove a configured ticketing provider."""
    return json.dumps(await _delete(f"/api/tickets/provider/{provider}"))


@mcp.tool()
async def get_ticket_template_variables() -> str:
    """List the variables a ticket template can reference (Jinja2 cheatsheet).

    Returns every {{ variable }} available to a TicketTemplate — dotted path,
    type, and description — plus the template `schema_version`. Fetch this before
    authoring or previewing a template with preview_ticket_template.
    """
    return json.dumps(await _get("/api/tickets/provider/template/variables"))


@mcp.tool()
async def preview_ticket_template(
    template: str,
    stage: str = "final",
    provider: str = "",
) -> str:
    """Dry-render a ticket template against synthetic content — no state touched.

    Shows what a TicketTemplate will produce before it's saved on a provider.
    Returns rendered_title / rendered_description, plus fell_back + warning when a
    template fails to render (the hard-coded body is used instead), and a provider
    transform_hint (e.g. Jira flattens markdown into ADF). Does NOT modify the
    saved template on the active provider.

    Args:
        template: JSON object for the TicketTemplate. Common fields:
            description_template, title_template (Jinja2 source strings); optional
            per-stage overrides description_template_{initial,final,failure} and
            title_template_{initial,final,failure}; field_defaults (dict of scalar
            custom-field defaults). `enabled` is forced on for the preview render.
        stage: Lifecycle slice to render — "initial" (creation), "final"
            (resolution), or "failure". Defaults to "final".
        provider: Optional provider name; when set, the response includes a
            transform hint for how that provider will mutate the rendered body.
    """
    body: dict[str, Any] = {"template": json.loads(template), "stage": stage}
    if provider:
        body["provider"] = provider
    return json.dumps(
        await _post("/api/tickets/provider/template/preview", body)
    )


# ---------------------------------------------------------------------------
# Artifact-ingestion — data source connectors
# ---------------------------------------------------------------------------


@mcp.tool()
async def list_connectors() -> str:
    """List all configured data source connectors."""
    return json.dumps(await _get("/api/ingest/connectors"))


@mcp.tool()
async def create_connector(
    name: str,
    connector_type: str,
    connection_config: str,
    poll_config: str = "{}",
    mapping_config: str = "{}",
) -> str:
    """Create a data source connector for automated artifact ingestion.

    Args:
        name: Connector display name.
        connector_type: Type (use list_connector_types to see available). E.g. "aws_guardduty", "aws_inspector", "qualys", "tenable".
        connection_config: JSON object with type-specific connection params (credentials, regions, etc.).
        poll_config: Optional JSON object with polling settings (interval_minutes, enabled, etc.).
        mapping_config: Optional JSON object with field mapping overrides.
    """
    body: dict[str, Any] = {
        "name": name,
        "connector_type": connector_type,
        "connection_config": json.loads(connection_config),
    }
    if poll_config != "{}":
        body["poll_config"] = json.loads(poll_config)
    if mapping_config != "{}":
        body["mapping_config"] = json.loads(mapping_config)
    return json.dumps(await _post("/api/ingest/connectors", body))


@mcp.tool()
async def get_connector(connector_id: str) -> str:
    """Get connector details including status and last poll time."""
    return json.dumps(await _get(f"/api/ingest/connectors/{connector_id}"))


@mcp.tool()
async def update_connector(
    connector_id: str,
    connection_config: str = "{}",
    poll_config: str = "{}",
    enabled: str = "",
) -> str:
    """Update a connector's configuration.

    Args:
        connector_id: Connector ID.
        connection_config: JSON object with updated connection params (merged, not replaced).
        poll_config: JSON object with updated polling settings.
        enabled: Set to "true" or "false" to enable/disable. Leave empty to keep current.
    """
    body: dict[str, Any] = {}
    if connection_config != "{}":
        body["connection_config"] = json.loads(connection_config)
    if poll_config != "{}":
        body["poll_config"] = json.loads(poll_config)
    if enabled:
        body["enabled"] = enabled.lower() == "true"
    return json.dumps(await _patch(f"/api/ingest/connectors/{connector_id}", body))


@mcp.tool()
async def delete_connector(connector_id: str) -> str:
    """Delete a data source connector."""
    return json.dumps(await _delete(f"/api/ingest/connectors/{connector_id}"))


@mcp.tool()
async def poll_connector(connector_id: str) -> str:
    """Trigger an immediate poll on a connector (fetch latest data from the source)."""
    return json.dumps(await _post(f"/api/ingest/connectors/{connector_id}/poll"))


@mcp.tool()
async def list_connector_types() -> str:
    """List available connector types and their required configuration fields."""
    return json.dumps(await _get("/api/ingest/connectors/types"))


@mcp.tool()
async def ingest_stats() -> str:
    """Get ingestion stats (total artifacts, connector health, last poll times)."""
    return json.dumps(await _get("/api/ingest/ingest/stats"))


# ---------------------------------------------------------------------------
# Connector + webhook reliability tools
# ---------------------------------------------------------------------------


@mcp.tool()
async def test_connector(connector_id: str) -> str:
    """Test a connector's connection without persisting artifacts. Returns record count or error details."""
    return json.dumps(await _post(f"/api/ingest/connectors/{connector_id}/test"))


@mcp.tool()
async def connector_health() -> str:
    """Get health summary across all connectors, sorted unhealthy-first. Shows circuit breaker state and consecutive failures."""
    return json.dumps(await _get("/api/ingest/connectors/health"))


@mcp.tool()
async def test_webhook(webhook_id: str) -> str:
    """Send a synthetic test event to a webhook and return the delivery result with per-attempt status codes."""
    return json.dumps(await _post(f"/api/triage/webhooks/{webhook_id}/test"))


@mcp.tool()
async def webhook_deliveries(webhook_id: str, limit: int = 20, status: str = "") -> str:
    """Get recent delivery history for a webhook.

    Args:
        webhook_id: Webhook ID.
        limit: Max records to return (default 20).
        status: Filter by "success" or "failed". Leave empty for all.
    """
    params: dict[str, Any] = {"limit": limit}
    if status:
        params["status"] = status
    return json.dumps(await _get(f"/api/triage/webhooks/{webhook_id}/deliveries", **params))


@mcp.tool()
async def validate_webhook_template(template: str, sample_event_type: str = "new_path") -> str:
    """Validate a Jinja2 webhook template against a synthetic event. Returns rendered output or parse error.

    Args:
        template: Jinja2 template string.
        sample_event_type: Event type for the sample data (default "new_path").
    """
    return json.dumps(await _post("/api/triage/webhooks/validate-template", {
        "template": template,
        "sample_event_type": sample_event_type,
    }))


# ---------------------------------------------------------------------------
# Graph-oracle — JEPA threat-model tools (session-managed)
# ---------------------------------------------------------------------------


async def _ensure_oracle_session() -> str:
    global _oracle_session
    if _oracle_session is None:
        result = await _post("/api/oracle/sessions", {})
        _oracle_session = result["session_id"]
        log.info("oracle session created: %s", _oracle_session)
    return _oracle_session


async def _oracle_call(method: str, params: dict | None = None) -> str:
    sid = await _ensure_oracle_session()
    client = await _http()
    r = await client.post(
        f"/api/oracle/sessions/{sid}/call",
        json={"method": method, "params": params or {}},
        timeout=600,
    )
    r.raise_for_status()
    result = r.json()
    return json.dumps(result.get("result", result))


_load_branch_task: asyncio.Task | None = None


@mcp.tool()
async def oracle_load_branch(branch_id: str) -> str:
    """Load an InfraDB branch graph into the oracle session. Must be called before any graph exploration or threat-model matching.

    For large graphs (1000+ nodes), encoding takes 2-5 minutes. This tool returns
    immediately once encoding has started. Use oracle_graph_info() to check when
    loading is complete.
    """
    global _load_branch_task
    sid = await _ensure_oracle_session()

    async def _do_load():
        client = await _http()
        r = await client.post(
            f"/api/oracle/sessions/{sid}/call",
            json={"method": "load_branch", "params": {"branch_id": branch_id}},
            timeout=600,
        )
        r.raise_for_status()
        return r.json()

    _load_branch_task = asyncio.create_task(_do_load())

    try:
        result = await asyncio.wait_for(asyncio.shield(_load_branch_task), timeout=10)
        return json.dumps({"status": "loaded", "branch_id": branch_id, "result": result.get("result", result)})
    except asyncio.TimeoutError:
        return json.dumps({
            "status": "encoding_started",
            "branch_id": branch_id,
            "message": (
                "Graph encoding started. The JEPA world model is computing embeddings "
                "for the infrastructure graph. This takes 2-5 minutes for large graphs. "
                "Use oracle_load_status() to check progress."
            ),
        })


@mcp.tool()
async def oracle_load_status() -> str:
    """Check whether the graph has finished loading after oracle_load_branch returned 'encoding_started'."""
    if _load_branch_task is None:
        return json.dumps({"status": "no_load_in_progress", "message": "No load_branch call has been made. Call oracle_load_branch first."})
    if not _load_branch_task.done():
        return json.dumps({"status": "encoding", "message": "Still encoding. The JEPA world model is computing embeddings. Check again in 30-60 seconds."})
    exc = _load_branch_task.exception()
    if exc is not None:
        return json.dumps({"status": "failed", "error": str(exc)})
    result = _load_branch_task.result()
    return json.dumps({"status": "loaded", "result": result.get("result", result)})


@mcp.tool()
async def oracle_graph_info() -> str:
    """Get node/edge counts, type distribution, and available edge types for the loaded graph."""
    return await _oracle_call("graph_info")


@mcp.tool()
async def oracle_list_nodes(node_type: str = "all", limit: int = 20) -> str:
    """Browse nodes in the loaded graph, optionally filtered by type."""
    return await _oracle_call("list_nodes", {"node_type": node_type, "limit": limit})


@mcp.tool()
async def oracle_get_node(query: str) -> str:
    """Look up a node by description. Finds the best semantic match with full details."""
    return await _oracle_call("get_node", {"query": query})


@mcp.tool()
async def oracle_search_nodes(node_description: str, node_type: str = "all", top_k: int = 10) -> str:
    """Search nodes by text similarity using MiniLM embeddings."""
    return await _oracle_call("search_nodes", {
        "node_description": node_description,
        "node_type": node_type,
        "top_k": top_k,
    })


@mcp.tool()
async def oracle_tm_add_node(name: str, description: str, node_type: str) -> str:
    """Add a node to the threat model."""
    return await _oracle_call("tm_add_node", {
        "name": name,
        "description": description,
        "node_type": node_type,
    })


@mcp.tool()
async def oracle_tm_add_edge(source: str, target: str, edge_type: str, description: str) -> str:
    """Add an edge to the threat model."""
    return await _oracle_call("tm_add_edge", {
        "source": source,
        "target": target,
        "edge_type": edge_type,
        "description": description,
    })


@mcp.tool()
async def oracle_tm_show() -> str:
    """View the current threat model (nodes and edges)."""
    return await _oracle_call("tm_show")


@mcp.tool()
async def oracle_tm_clear() -> str:
    """Clear the current threat model."""
    return await _oracle_call("tm_clear")


@mcp.tool()
async def oracle_tm_match(top_k: int = 5) -> str:
    """Match the threat model against the real infrastructure graph. Returns a Mermaid diagram with node matches (cosine scores), BFS paths (energy scores), and implicit edges."""
    return await _oracle_call("tm_match", {"top_k": top_k})


@mcp.tool()
async def oracle_tm_match_refine(top_k: int = 5, max_iterations: int = 3) -> str:
    """Iterative energy-scored refinement of the threat model match. Returns Mermaid diagrams per iteration showing entry candidates, path transitions, and convergence."""
    return await _oracle_call("tm_match_refine", {
        "top_k": top_k,
        "max_iterations": max_iterations,
    })


@mcp.tool()
async def oracle_submit_attack_path(nodes: str, description: str = "") -> str:
    """Submit a discovered attack path as a chain of node descriptions (separated by ' -> '). The path is energy-scored and forwarded to triage.

    Args:
        nodes: Node descriptions separated by ' -> '. Example: "public API gateway -> auth service -> database credentials -> production DB"
        description: Optional description of the attack path.
    """
    return await _oracle_call("submit_attack_path", {
        "nodes": nodes,
        "description": description,
    })


@mcp.tool()
async def oracle_submit_matched_path(description: str = "") -> str:
    """Submit attack paths from the current threat model's matched nodes. Requires tm_match or tm_match_refine to have been run first."""
    return await _oracle_call("submit_matched_path", {"description": description})


@mcp.tool()
async def oracle_tm_list_templates(category: str = "") -> str:
    """List available threat model templates. Categories: identity, network, data, supply_chain, cloud_services."""
    params = {}
    if category:
        params["category"] = category
    return await _oracle_call("tm_list_templates", params)


@mcp.tool()
async def oracle_tm_load_template(name: str) -> str:
    """Load a threat model template by name. Replaces the current threat model."""
    return await _oracle_call("tm_load_template", {"name": name})


@mcp.tool()
async def oracle_tm_save(name: str, description: str, category: str, source_template: str = "") -> str:
    """Save the current threat model as a reusable template.

    Args:
        name: Template name (kebab-case, e.g. 'refined-iam-escalation-aws-prod').
        description: What this attack pattern does.
        category: One of: identity, network, data, supply_chain, cloud_services.
        source_template: Name of the seed template this was refined from, if any.
    """
    params: dict[str, Any] = {
        "name": name,
        "description": description,
        "category": category,
    }
    if source_template:
        params["source_template"] = source_template
    return await _oracle_call("tm_save", params)


@mcp.tool()
async def oracle_reset_session() -> str:
    """Destroy the current oracle session and start fresh on the next tool call."""
    global _oracle_session, _load_branch_task
    if _load_branch_task is not None and not _load_branch_task.done():
        _load_branch_task.cancel()
    _load_branch_task = None
    if _oracle_session:
        try:
            await _delete(f"/api/oracle/sessions/{_oracle_session}")
        except Exception:
            pass
        _oracle_session = None
    return json.dumps({"status": "session reset"})


def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
