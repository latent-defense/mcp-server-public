"""HTTP client for the Latent Defense portal API."""

from __future__ import annotations

import os

import httpx


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        raise RuntimeError(f"{name} environment variable is required")
    return val


def make_client() -> httpx.AsyncClient:
    base_url = os.environ.get("LATENT_DEFENSE_URL", "https://portal.latentdefense.ai")
    api_key = _require_env("LATENT_DEFENSE_API_KEY")
    verify = os.environ.get("LATENT_DEFENSE_VERIFY_SSL", "true").lower() not in ("0", "false", "no")
    return httpx.AsyncClient(
        base_url=base_url,
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=120,
        follow_redirects=True,
        verify=verify,
    )
