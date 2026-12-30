"""StudyLedger non-sensitive user preferences validation and persistence helpers."""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import math
import re
import sqlite3
from typing import Any


VALID_THEMES = frozenset({"light", "dark", "sepia", "high_contrast"})
VALID_FONT_SCALES = frozenset({"normal", "large", "xlarge"})
VALID_DENSITIES = frozenset({"comfortable", "compact"})
VALID_PREF_SOURCE_TYPES = frozenset({"ocr_board", "asr_voice", "manual_note"})
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

DEFAULT_USER_PREFS: dict[str, Any] = {
    "theme": "light",
    "font_scale": "normal",
    "density": "comfortable",
    "reduce_motion": False,
    "swipe_nav": True,
    "show_fab": True,
    "compact_banner": False,
    "pass_threshold": 0.60,
    "auto_confirm_on_pass": False,
    "search_limit": 10,
    "default_source_type": "ocr_board",
    "default_lecture": "",
    "device_name": "local-web",
    "markdown_permanent_only": True,
    "keep_ocr_thumbnail": True,
}


def validate_user_prefs(patch: dict[str, Any], base: dict[str, Any] | None = None) -> dict[str, Any]:
    """Strictly validate and merge a partial user preference update."""
    if not isinstance(patch, dict):
        raise ValueError("preferences must be a JSON object")
    unknown = sorted(set(patch.keys()) - set(DEFAULT_USER_PREFS.keys()))
    if unknown:
        raise ValueError(f"Unknown preference keys: {', '.join(unknown)}")
    merged = dict(DEFAULT_USER_PREFS)
    if base is not None:
        for k, v in base.items():
            if k in DEFAULT_USER_PREFS:
                merged[k] = v

    enum_rules: dict[str, frozenset[str]] = {
        "theme": VALID_THEMES,
        "font_scale": VALID_FONT_SCALES,
        "density": VALID_DENSITIES,
        "default_source_type": VALID_PREF_SOURCE_TYPES,
    }
    bool_keys = (
        "reduce_motion",
        "swipe_nav",
        "show_fab",
        "compact_banner",
        "auto_confirm_on_pass",
        "markdown_permanent_only",
        "keep_ocr_thumbnail",
    )

    for key, val in patch.items():
        if key in enum_rules:
            if not isinstance(val, str) or val not in enum_rules[key]:
                raise ValueError(f"Invalid value for {key!r}: {val!r}; allowed={sorted(enum_rules[key])}")
            merged[key] = val
        elif key in bool_keys:
            if not isinstance(val, bool):
                raise ValueError(f"Preference {key!r} must be a boolean")
            merged[key] = val
        elif key == "pass_threshold":
            if isinstance(val, bool) or val is None:
                raise ValueError("pass_threshold must be a finite number between 0.40 and 1.00")
            try:
                num = float(val)
            except (TypeError, ValueError) as exc:
                raise ValueError("pass_threshold must be a finite number between 0.40 and 1.00") from exc
            if not math.isfinite(num) or num < 0.40 or num > 1.00:
                raise ValueError(f"pass_threshold must be within [0.40, 1.00]; got {val!r}")
            merged[key] = round(num, 2)
        elif key == "search_limit":
            if isinstance(val, bool) or val is None:
                raise ValueError("search_limit must be an integer between 1 and 50")
            if isinstance(val, int):
                lim = val
            elif isinstance(val, float):
                if not math.isfinite(val) or not val.is_integer():
                    raise ValueError("search_limit must be an integer between 1 and 50")
                lim = int(val)
            elif isinstance(val, str) and val.strip():
                try:
                    lim = int(val.strip())
                except ValueError as exc:
                    raise ValueError("search_limit must be an integer between 1 and 50") from exc
            else:
                raise ValueError("search_limit must be an integer between 1 and 50")
            if lim < 1 or lim > 50:
                raise ValueError(f"search_limit must be within [1, 50]; got {lim}")
            merged[key] = lim
        elif key == "default_lecture":
            if not isinstance(val, str):
                raise ValueError("default_lecture must be a string")
            cleaned = val.strip()
            if len(cleaned) > 64 or _CTRL_CHAR_RE.search(cleaned):
                raise ValueError("default_lecture must be <= 64 chars with no control characters")
            merged[key] = cleaned
        elif key == "device_name":
            if not isinstance(val, str):
                raise ValueError("device_name must be a string")
            cleaned = val.strip()
            if not cleaned or len(cleaned) > 48 or _CTRL_CHAR_RE.search(cleaned):
                raise ValueError("device_name must be 1..48 chars with no control characters")
            merged[key] = cleaned
    return merged


def load_preferences(conn: sqlite3.Connection, owner: str) -> dict[str, Any]:
    """Load persisted preferences merged onto defaults, skipping invalid entries."""
    merged = dict(DEFAULT_USER_PREFS)
    row = conn.execute(
        "SELECT prefs_json FROM study_preferences WHERE owner = ?",
        (owner,),
    ).fetchone()
    if row is not None:
        try:
            raw = json.loads(str(row["prefs_json"]))
        except (json.JSONDecodeError, TypeError, ValueError):
            raw = None
        if isinstance(raw, dict):
            for key, val in raw.items():
                if key not in DEFAULT_USER_PREFS:
                    continue
                try:
                    merged = validate_user_prefs({key: val}, base=merged)
                except ValueError:
                    continue
    return merged


def save_preferences(
    conn: sqlite3.Connection,
    owner: str,
    updated: dict[str, Any],
    eff_now: float,
) -> dict[str, Any]:
    """Upsert already-validated preferences for an owner."""
    conn.execute(
        """INSERT INTO study_preferences (owner, prefs_json, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(owner) DO UPDATE SET
               prefs_json = excluded.prefs_json,
               updated_at = excluded.updated_at""",
        (owner, json.dumps(updated, ensure_ascii=False, sort_keys=True), eff_now),
    )
    conn.commit()
    return updated


def clear_preferences(conn: sqlite3.Connection, owner: str, eff_now: float) -> dict[str, Any]:
    """Reset persisted preferences back to DEFAULT_USER_PREFS."""
    defaults = dict(DEFAULT_USER_PREFS)
    return save_preferences(conn, owner, defaults, eff_now)
