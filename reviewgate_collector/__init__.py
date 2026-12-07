"""ReviewGate — Unified Apple Release & Rejection Gate CLI and MCP server (iOS + macOS)."""

from __future__ import annotations

import os
from typing import Optional

__version__ = "0.3.0"

DEFAULT_REVIEWGATE_API_URL = "https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev"


def resolve_api_url(api_url: Optional[str] = None, api_key: Optional[str] = None) -> Optional[str]:
    """
    Resolve the Cloud Verdict API URL.

    - Explicit `api_url` or `REVIEWGATE_API_URL` env var always wins.
    - When `api_key` or `REVIEWGATE_API_KEY` is provided without an explicit URL,
      automatically target `DEFAULT_REVIEWGATE_API_URL`.
    - When neither URL nor API key is provided, return `None` to stay in local-only mode.
    """
    explicit = (api_url or os.environ.get("REVIEWGATE_API_URL") or "").strip()
    if explicit:
        return explicit
    effective_key = (api_key or os.environ.get("REVIEWGATE_API_KEY") or "").strip()
    if effective_key:
        return DEFAULT_REVIEWGATE_API_URL
    return None
