"""Read-only workbench metadata for the optional local Web console.

This module never opens a database. ``GET /api/workbench/capabilities``
returns the enabled Local Web UI workbench modules and the authenticated
API routes they call, so operators and tests can introspect the offline
single-page workbench without touching SQLite.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from typing import Any

from layered_memory import __version__


WORKBENCH_MODULES: tuple[dict[str, Any], ...] = (
    {
        "id": "overview",
        "title": "Overview & Health",
        "routes": (
            "GET /api/health/doctor",
            "GET /api/audit/verify",
        ),
    },
    {
        "id": "packer",
        "title": "Context Packer",
        "routes": ("POST /api/pack",),
    },
    {
        "id": "timeline",
        "title": "Timeline & Digest",
        "routes": (
            "GET /api/timeline",
            "GET /api/digest",
        ),
    },
    {
        "id": "policy",
        "title": "Policy & Secret Scan",
        "routes": (
            "POST /api/policy/check",
            "POST /api/policy/scan",
        ),
    },
    {
        "id": "graph",
        "title": "Graph & Consolidate",
        "routes": (
            "GET /api/graph/recall",
            "GET /api/graph/neighbors",
            "GET /api/consolidate/plan",
        ),
    },
    {
        "id": "handoff",
        "title": "Handoff & Export",
        "routes": (
            "POST /api/handoff/export",
            "POST /api/handoff/verify",
            "GET /api/export/markdown",
        ),
    },
    {
        "id": "explain",
        "title": "Explain / Why-Not",
        "routes": (
            "GET /api/recall/explain",
            "GET /api/recall/why-not",
        ),
    },
    {
        "id": "staging",
        "title": "Staging & Review",
        "routes": (
            "GET /api/staging/proposals",
            "POST /api/staging/propose",
            "POST /api/staging/review",
        ),
    },
    {
        "id": "federation",
        "title": "Federation",
        "routes": (
            "GET /api/federation/sources",
            "GET /api/federation/recall",
            "POST /api/federation/pack",
        ),
    },
    {
        "id": "watches",
        "title": "Watches & Alerts",
        "routes": (
            "GET /api/watches",
            "POST /api/watches",
            "POST /api/watches/remove",
            "DELETE /api/watches",
            "GET /api/watches/evaluate",
        ),
    },
)

CAPABILITIES_ROUTE = "GET /api/workbench/capabilities"


def workbench_capabilities(
    *,
    read_only: bool = False,
    federated_sources: int = 0,
) -> dict[str, Any]:
    """Return enabled workbench modules and routes without touching the DB."""
    if isinstance(federated_sources, bool) or not isinstance(federated_sources, int):
        raise ValueError("federated_sources must be an integer")
    if federated_sources < 0:
        raise ValueError("federated_sources must be >= 0")
    modules: list[dict[str, Any]] = []
    routes: list[str] = [CAPABILITIES_ROUTE]
    for item in WORKBENCH_MODULES:
        module_routes = [str(route) for route in item["routes"]]
        modules.append(
            {
                "id": str(item["id"]),
                "title": str(item["title"]),
                "routes": module_routes,
            }
        )
        for route in module_routes:
            if route not in routes:
                routes.append(route)
    for route in (
        "POST /api/grounding/verify",
        "GET /api/grounding/provenance",
    ):
        if route not in routes:
            routes.append(route)
    payload = {
        "ok": True,
        "version": __version__,
        "offline": True,
        "read_only": bool(read_only),
        "federated_sources": int(federated_sources),
        "grounding": True,
        "modules": modules,
        "routes": routes,
    }
    json.dumps(payload, ensure_ascii=False, allow_nan=False)
    return payload
