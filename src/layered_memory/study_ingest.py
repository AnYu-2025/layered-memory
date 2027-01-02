"""Stateless provider abstraction, privacy desensitization gate, draft extraction, and Socratic hints.

Implements Plan B's replaceable stateless OCR/ASR/LLM boundary with zero
third-party runtime dependencies:
- ``sanitize_for_stateless_api`` scrubs tokens, emails, phone numbers, ID cards,
  student IDs, and explicit personal reflection lines BEFORE any text leaves
  the local device or enters a draft extractor.
- ``LocalHeuristicDraftProvider`` runs 100% offline using course glossary
  matching and deterministic OCR homophone typo checks.
- ``OpenAICompatibleStatelessProvider`` is an opt-in stdlib HTTPS client
  enforcing SSRF protections, disabled redirects, bounded responses, and zero
  API key leakage.
- ``StudyIngestService.generate_socratic_hint`` generates progressive Level 1-3
  guardrail hints while enforcing visibility and spoiler-free verification.
"""

# SPDX-License-Identifier: MIT

from __future__ import annotations

import ipaddress
import json
import re
import socket
import sqlite3
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterable, Protocol
from urllib.parse import urlparse

from layered_memory.service import Access, tokens
from layered_memory.study_guardrail import StudyLedgerService, _course_key, _review_concepts


MAX_RAW_TEXT_CHARS = 32768
MAX_DRAFT_SUMMARY_CHARS = 240
MAX_KEY_CONCEPTS = 6
DEFAULT_PROVIDER_TIMEOUT_SEC = 15.0
DEFAULT_MAX_RESPONSE_BYTES = 262144

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "reflection",
        re.compile(r"(?im)^\s*(?:reflection|个人反思|敏感反思)\s*[:：].*$"),
        "[REDACTED_REFLECTION]",
    ),
    (
        "secret",
        re.compile(
            r"(?:Bearer\s+[A-Za-z0-9._\-]{12,}"
            r"|sk-[A-Za-z0-9_\-]{12,}"
            r"|ghp_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|AKIA[0-9A-Z]{16})"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "id_card",
        re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
        "[REDACTED_ID]",
    ),
    (
        "phone",
        re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        "student_id",
        re.compile(r"(?i)(?:学号|student[_\s\-]?id)[:：\s]*[A-Za-z0-9_\-]{4,24}"),
        "[REDACTED_STUDENT_ID]",
    ),
)

_OCR_TYPO_FIXES: tuple[tuple[str, str], ...] = (
    ("缺页中段", "缺页中断"),
    ("信豪量", "信号量"),
    ("死所", "死锁"),
    ("缩引节点", "索引节点"),
    ("快标", "快表"),
    ("虚似内存", "虚拟内存"),
    ("页标", "页表"),
)

_GARBLED_SPAN_RE = re.compile(r"[\ufffd\x00-\x08\x0b\x0c\x0e-\x1f]{1,8}|[A-Za-z]{2,}\ufffd+[A-Za-z0-9]*")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9\u4e00-\u9fff]+")
_NORM_WS_RE = re.compile(r"[\s,，。；;、:：()（）\[\]【】\"'“”‘’/\\]+")
_SENTENCE_SPLIT_RE = re.compile(r"[。！？!?;\n；]+")
_VALID_SOURCE_TYPES = frozenset({"ocr_board", "asr_voice", "manual_note"})


@dataclass(frozen=True)
class DesensitizationResult:
    """Result of privacy redaction; ``redactions`` holds only category & count."""

    sanitized_text: str
    redactions: tuple[dict[str, Any], ...]
    redaction_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "redaction_count": self.redaction_count,
            "redactions": [dict(item) for item in self.redactions],
        }


def sanitize_for_stateless_api(text: str) -> DesensitizationResult:
    """Redact credentials, PII, and explicit reflection lines before external/draft use."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    current = text
    redactions: list[dict[str, Any]] = []
    total = 0
    for category, pattern, placeholder in _REDACTION_RULES:
        current, count = pattern.subn(placeholder, current)
        if count > 0:
            redactions.append({"category": category, "count": count})
            total += count
    return DesensitizationResult(
        sanitized_text=current,
        redactions=tuple(redactions),
        redaction_count=total,
    )


def detect_suspect_ocr_spans(text: str) -> list[dict[str, str]]:
    """Flag common Chinese CS OCR homophone typos and garbled spans for human inspection."""
    spans: list[dict[str, str]] = []
    for wrong, suggested in _OCR_TYPO_FIXES:
        if wrong in text:
            spans.append(
                {
                    "span": wrong,
                    "suggested": suggested,
                    "reason": "常见专业课 OCR 同音/形近错字",
                }
            )
    seen_garbled: set[str] = set()
    for match in _GARBLED_SPAN_RE.finditer(text):
        frag = match.group(0)
        if frag not in seen_garbled:
            seen_garbled.add(frag)
            spans.append(
                {
                    "span": frag,
                    "suggested": "",
                    "reason": "疑似乱码或控制字符，建议双栏核对原图/录音",
                }
            )
    return spans


def _mask_prefix(value: str) -> str:
    clean = value.strip()
    if not clean:
        return "…"
    if len(clean) <= 2:
        return f"{clean[0]}…"
    return f"{clean[:2]}…"


def _clean_slug(text: str) -> str:
    lowered = text.lower().strip()
    slug = _SAFE_SLUG_RE.sub("-", lowered).strip("-")
    if not slug:
        return "study-note"
    return slug[:36].strip("-") or "study-note"


def _normalize_for_match(text: str) -> str:
    return _NORM_WS_RE.sub("", text.lower())


def _ensure_spoiler_free(
    hint: str,
    summary: str | None,
    *,
    allowed_phrases: Iterable[str] = (),
) -> bool:
    """Return True iff ``hint`` does not leak ``summary`` or long summary windows."""
    if not summary:
        return True
    norm_hint = _normalize_for_match(hint)
    norm_sum = _normalize_for_match(summary)
    if not norm_hint or not norm_sum:
        return True
    if len(norm_sum) >= 6 and norm_sum in norm_hint:
        return False

    allowed_norms = [
        _normalize_for_match(p)
        for p in allowed_phrases
        if p and _normalize_for_match(p)
    ]
    window_len = 10
    if len(norm_sum) >= window_len:
        for i in range(len(norm_sum) - window_len + 1):
            win = norm_sum[i : i + window_len]
            if any(win in ap for ap in allowed_norms):
                continue
            if win in norm_hint:
                return False
    return True


class OcrProvider(Protocol):
    """Pluggable stateless OCR adapter (board/PPT image -> text)."""

    def extract_text(self, image_bytes: bytes, *, mime_type: str = "image/png") -> str: ...


class AsrProvider(Protocol):
    """Pluggable stateless ASR adapter (short classroom audio -> text)."""

    def transcribe(self, audio_bytes: bytes, *, mime_type: str = "audio/wav") -> str: ...


class LlmDraftProvider(Protocol):
    """Pluggable stateless draft-extraction & Socratic hint generator."""

    def extract_draft(
        self,
        sanitized_text: str,
        *,
        source_type: str,
        course_terms: list[dict[str, Any]],
    ) -> dict[str, Any]: ...

    def generate_hint(self, prompt_context: dict[str, Any]) -> str: ...


class LocalHeuristicDraftProvider:
    """100% offline zero-dependency draft & Socratic hint provider."""

    origin = "local_heuristic"

    def extract_draft(
        self,
        sanitized_text: str,
        *,
        source_type: str,
        course_terms: list[dict[str, Any]],
    ) -> dict[str, Any]:
        lower_text = sanitized_text.lower()
        matched_terms: list[dict[str, Any]] = []
        matched_keys: list[str] = []
        concepts: list[str] = []
        seen_concepts: set[str] = set()

        def _add_concept(item: str) -> None:
            c = item.strip()
            if not c or c.startswith("[REDACTED_") or len(concepts) >= MAX_KEY_CONCEPTS:
                return
            key = c.lower()
            if key not in seen_concepts:
                seen_concepts.add(key)
                concepts.append(c)

        for term_entry in course_terms:
            t_name = str(term_entry.get("term") or "").strip()
            aliases = [str(a).strip() for a in (term_entry.get("aliases") or []) if str(a).strip()]
            ck = str(term_entry.get("canonical_key") or "").strip()
            candidates = [t_name, *aliases]
            hit_score = 0
            for cand in candidates:
                if cand and cand.lower() in lower_text:
                    hit_score += 2 if cand == t_name else 1
            # Also allow matching the corrected version when an OCR typo is present
            for wrong, suggested in _OCR_TYPO_FIXES:
                if wrong in sanitized_text and any(c.lower() == suggested.lower() for c in candidates):
                    hit_score += 1
            if hit_score > 0:
                matched_terms.append({"score": hit_score, "entry": term_entry})
                if ck and ck not in matched_keys:
                    matched_keys.append(ck)
                _add_concept(t_name)

        matched_terms.sort(key=lambda item: int(item["score"]), reverse=True)
        if matched_terms:
            best = matched_terms[0]["entry"]
            canonical_key = str(best.get("canonical_key") or "study-note")
            best_term = str(best.get("term") or canonical_key)
            question = f"请解释「{best_term}」的核心定义与关键流程？"
        else:
            first_seg = next(
                (seg.strip() for seg in _SENTENCE_SPLIT_RE.split(sanitized_text) if seg.strip()),
                sanitized_text.strip(),
            )
            canonical_key = _clean_slug(first_seg[:24])
            lead = first_seg[:20].strip()
            question = f"关于「{lead}」的核心要点是什么？"

        # Fill remaining concept slots from salient tokens in sanitized text
        for tok in sorted(tokens(sanitized_text), key=lambda t: (-len(t), t)):
            if tok.startswith("redacted"):
                continue
            if len(tok) < 2:
                continue
            _add_concept(tok)

        compact_lines = [
            seg.strip()
            for seg in _SENTENCE_SPLIT_RE.split(sanitized_text)
            if seg.strip() and not seg.strip().startswith("[REDACTED_")
        ]
        summary_raw = "；".join(compact_lines) if compact_lines else sanitized_text.strip()
        summary = summary_raw[:MAX_DRAFT_SUMMARY_CHARS].strip()

        suspect_spans = detect_suspect_ocr_spans(sanitized_text)
        return {
            "canonical_key": canonical_key,
            "question": question,
            "summary": summary,
            "key_concepts": concepts,
            "suspect_ocr_spans": suspect_spans,
            "matched_glossary_keys": matched_keys,
            "draft_origin": self.origin,
            "source_type": source_type,
        }

    def generate_hint(self, prompt_context: dict[str, Any]) -> str:
        level = int(prompt_context.get("hint_level") or 1)
        lecture = str(prompt_context.get("lecture_id") or "对应课次")
        source_ref = str(prompt_context.get("source_ref") or "").strip()
        term_label = str(prompt_context.get("term_label") or prompt_context.get("canonical_key") or "该概念")
        concept_hints = [str(h) for h in (prompt_context.get("masked_concept_hints") or [])]
        missing_hints = [str(h) for h in (prompt_context.get("missing_concept_hints") or [])]
        def_hint = str(prompt_context.get("glossary_hint") or "").strip()
        concept_count = int(prompt_context.get("concept_count") or len(concept_hints))

        loc = f"（来源：{source_ref}）" if source_ref else ""
        if level <= 1:
            return (
                f"【线索提示 L1】先回想《{lecture}》{loc} 中与「{term_label}」相关的核心场景："
                f"这个概念要解决什么问题？尝试先用自己的话写出至少 {max(1, min(3, concept_count))} 个关键步骤。"
            )
        if level == 2:
            chips = "、".join(concept_hints[:4]) if concept_hints else "先梳理因果顺序"
            focus = f" 上次作答遗漏方向：{ '、'.join(missing_hints[:2]) }。" if missing_hints else ""
            return (
                f"【结构提示 L2】答案围绕 {max(1, concept_count)} 个要点展开，"
                f"可从这些首字线索切入：{chips}。{focus}"
            ).strip()
        # Level 3: still spoiler-free, asks guiding Socratic verification question
        chips = "、".join(concept_hints[:5]) if concept_hints else "输入 → 处理 → 结果"
        extra = f" 术语角度提示：{def_hint}。" if def_hint else ""
        return (
            f"【引导追问 L3】请对照「{chips}」逐一检查："
            f"如果忽略其中一个环节，系统会出现什么异常？{extra}完成自述后再提交检验。"
        ).strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise ValueError(f"HTTP redirects are disabled for stateless providers (status {code})")


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_stateless_endpoint(url: str, *, allow_private_hosts: bool = False) -> str:
    """Enforce HTTPS and reject loopback/private/link-local targets unless explicitly allowed."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("endpoint_url must be a non-empty HTTPS URL")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise ValueError(f"Stateless provider endpoint must use https:// scheme, got {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Stateless provider endpoint must not contain embedded credentials")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Stateless provider endpoint must include a hostname")

    if not allow_private_hosts:
        lower_host = hostname.lower()
        if lower_host == "localhost" or lower_host.endswith(".localhost"):
            raise ValueError(f"Disallowed loopback host for stateless provider: {hostname!r}")
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None
        if literal_ip is not None:
            if _is_disallowed_ip(literal_ip):
                raise ValueError(f"Disallowed non-public IP for stateless provider: {hostname!r}")
        else:
            port = parsed.port or 443
            try:
                infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(f"Could not resolve stateless provider host {hostname!r}: {exc}") from exc
            for info in infos:
                addr_str = str(info[4][0])
                ip_obj = ipaddress.ip_address(addr_str)
                if _is_disallowed_ip(ip_obj):
                    raise ValueError(f"Stateless provider host {hostname!r} resolved to disallowed IP {addr_str!r}")
    return cleaned


class OpenAICompatibleStatelessProvider:
    """Opt-in stdlib HTTPS client for OpenAI-compatible stateless chat completions.

    Only receives already-desensitized single-turn text; never holds ``Access``,
    never stores long-term memory, disables redirects, enforces SSRF checks,
    bounds response bytes, and never leaks ``api_key`` in errors or ``repr()``.
    """

    origin = "openai_compatible_stateless"

    def __init__(
        self,
        endpoint_url: str,
        api_key: str,
        model: str,
        *,
        timeout_sec: float = DEFAULT_PROVIDER_TIMEOUT_SEC,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        allow_private_hosts: bool = False,
    ) -> None:
        self.endpoint_url = _validate_stateless_endpoint(
            endpoint_url, allow_private_hosts=allow_private_hosts
        )
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key must be a non-empty string")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        self._api_key = api_key.strip()
        self.model = model.strip()
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.allow_private_hosts = bool(allow_private_hosts)

    def __repr__(self) -> str:
        return (
            f"OpenAICompatibleStatelessProvider(endpoint_url={self.endpoint_url!r}, "
            f"model={self.model!r}, api_key='[REDACTED]')"
        )

    def _scrub_secret(self, msg: str) -> str:
        return msg.replace(self._api_key, "[REDACTED]") if self._api_key else msg

    def _post_json(self, messages: list[dict[str, str]], *, json_mode: bool = False) -> str:
        _validate_stateless_endpoint(self.endpoint_url, allow_private_hosts=self.allow_private_hosts)
        body_obj: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }
        if json_mode:
            body_obj["response_format"] = {"type": "json_object"}
        raw_req = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint_url,
            data=raw_req,
            method="POST",
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Authorization": f"Bearer {self._api_key}",
            },
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                data = resp.read(self.max_response_bytes + 1)
                if len(data) > self.max_response_bytes:
                    raise ValueError(
                        f"Stateless provider response exceeded max_response_bytes ({self.max_response_bytes})"
                    )
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                self._scrub_secret(f"Stateless provider HTTP error {exc.code}: {exc.reason}")
            ) from exc
        except ValueError:
            raise
        except Exception as exc:
            raise RuntimeError(self._scrub_secret(f"Stateless provider request failed: {exc}")) from exc

        try:
            parsed = json.loads(data.decode("utf-8"))
            content = str(parsed["choices"][0]["message"]["content"])
        except Exception as exc:
            raise RuntimeError(self._scrub_secret(f"Malformed stateless provider response: {exc}")) from exc
        return content.strip()

    def extract_draft(
        self,
        sanitized_text: str,
        *,
        source_type: str,
        course_terms: list[dict[str, Any]],
    ) -> dict[str, Any]:
        term_names = [str(t.get("term") or "") for t in course_terms[:20] if t.get("term")]
        sys_prompt = (
            "You extract a structured study note draft strictly as JSON with keys: "
            "canonical_key, question, summary, key_concepts (list of <=6 strings)."
        )
        user_prompt = json.dumps(
            {
                "source_type": source_type,
                "course_terms": term_names,
                "sanitized_text": sanitized_text,
            },
            ensure_ascii=False,
        )
        content = self._post_json(
            [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
            json_mode=True,
        )
        obj = json.loads(content)
        if not isinstance(obj, dict):
            raise ValueError("LLM draft response must be a JSON object")
        raw_concepts = obj.get("key_concepts")
        concepts = (
            [str(c).strip() for c in raw_concepts if str(c).strip()][:MAX_KEY_CONCEPTS]
            if isinstance(raw_concepts, list)
            else []
        )
        return {
            "canonical_key": _clean_slug(str(obj.get("canonical_key") or "study-note")),
            "question": str(obj.get("question") or "").strip(),
            "summary": str(obj.get("summary") or "").strip()[:MAX_DRAFT_SUMMARY_CHARS],
            "key_concepts": concepts,
            "suspect_ocr_spans": detect_suspect_ocr_spans(sanitized_text),
            "matched_glossary_keys": [],
            "draft_origin": self.origin,
            "source_type": source_type,
        }

    def generate_hint(self, prompt_context: dict[str, Any]) -> str:
        sys_prompt = (
            "You are a Socratic tutor. Provide a short spoiler-free hint guiding the student "
            "to recall the answer themselves. Never give the full definition or final answer."
        )
        user_prompt = json.dumps(prompt_context, ensure_ascii=False)
        return self._post_json(
            [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user_prompt}],
            json_mode=False,
        )


class StudyIngestService:
    """Coordinates privacy desensitization, draft extraction, and spoiler-free hints."""

    def __init__(
        self,
        study: StudyLedgerService,
        *,
        draft_provider: LlmDraftProvider | None = None,
        ocr_provider: OcrProvider | None = None,
        asr_provider: AsrProvider | None = None,
    ) -> None:
        self.study = study
        self.svc = study.svc
        self.draft_provider: LlmDraftProvider = (
            draft_provider if draft_provider is not None else LocalHeuristicDraftProvider()
        )
        self.ocr_provider = ocr_provider
        self.asr_provider = asr_provider

    def _connect_sidecar(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.study.sidecar_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout = 10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _provider_origin(self) -> str:
        return str(getattr(self.draft_provider, "origin", type(self.draft_provider).__name__))

    def extract_note_draft(
        self,
        access: Access,
        *,
        raw_text: str,
        source_type: str = "ocr_board",
        source_ref: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Sanitize raw OCR/ASR/note text and return a structured draft without saving to DB."""
        _ = now  # reserved for future audit hooks without changing contract
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise ValueError("raw_text must be a non-empty string")
        if len(raw_text) > MAX_RAW_TEXT_CHARS:
            raise ValueError(f"raw_text exceeds maximum length ({MAX_RAW_TEXT_CHARS} chars)")
        norm_source = source_type.strip() if source_type and source_type.strip() else "ocr_board"
        if norm_source not in _VALID_SOURCE_TYPES:
            raise ValueError(f"Unsupported source_type {norm_source!r}; expected one of {sorted(_VALID_SOURCE_TYPES)}")

        desens = sanitize_for_stateless_api(raw_text)
        terms = [
            entry.to_dict()
            for entry in self.study.glossary.list_terms(
                access.owner,
                access.project,
                include_global=(access.project is None),
            )
        ]
        draft = self.draft_provider.extract_draft(
            desens.sanitized_text,
            source_type=norm_source,
            course_terms=terms,
        )
        return {
            "canonical_key": str(draft.get("canonical_key") or "study-note"),
            "question": str(draft.get("question") or "").strip(),
            "summary": str(draft.get("summary") or "").strip()[:MAX_DRAFT_SUMMARY_CHARS],
            "key_concepts": [str(c) for c in (draft.get("key_concepts") or [])][:MAX_KEY_CONCEPTS],
            "suspect_ocr_spans": list(draft.get("suspect_ocr_spans") or []),
            "matched_glossary_keys": [str(k) for k in (draft.get("matched_glossary_keys") or [])],
            "desensitization": desens.to_dict(),
            "draft_origin": str(draft.get("draft_origin") or self._provider_origin()),
            "source_type": norm_source,
            "source_ref": source_ref.strip(),
            "stateless_only": True,
            "sanitized_preview": desens.sanitized_text,
        }

    def ingest_media_draft(
        self,
        access: Access,
        *,
        payload_bytes: bytes,
        source_type: str,
        mime_type: str = "",
        source_ref: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Convert image/audio bytes via configured stateless OCR/ASR provider, then extract draft."""
        if not isinstance(payload_bytes, (bytes, bytearray)) or not payload_bytes:
            raise ValueError("payload_bytes must be non-empty bytes")
        if source_type == "ocr_board":
            if self.ocr_provider is None:
                raise RuntimeError("No OCR provider is configured; supply ocr_provider or submit OCR text directly.")
            text = self.ocr_provider.extract_text(bytes(payload_bytes), mime_type=mime_type or "image/png")
        elif source_type == "asr_voice":
            if self.asr_provider is None:
                raise RuntimeError("No ASR provider is configured; supply asr_provider or submit transcript text directly.")
            text = self.asr_provider.transcribe(bytes(payload_bytes), mime_type=mime_type or "audio/wav")
        else:
            raise ValueError(f"Unsupported media source_type {source_type!r}; expected 'ocr_board' or 'asr_voice'")
        return self.extract_note_draft(
            access,
            raw_text=text,
            source_type=source_type,
            source_ref=source_ref,
            now=now,
        )

    def generate_socratic_hint(
        self,
        access: Access,
        memory_id: str,
        *,
        hint_level: int = 1,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Generate a spoiler-free progressive Socratic hint (Level 1-3) for a visible card."""
        if isinstance(hint_level, bool) or hint_level not in (1, 2, 3):
            raise ValueError(f"hint_level must be 1, 2, or 3; got {hint_level!r}")
        eff_now = float(now if now is not None else time.time())
        live = self.svc.get_memory(access, memory_id, now=eff_now)
        if live is None:
            raise ValueError(f"Memory {memory_id!r} is not live for this access")

        cid = _course_key(access.project)
        conn = self._connect_sidecar()
        try:
            card_row = conn.execute(
                """SELECT canonical_key, lecture_id, source_ref, raw_question,
                          key_concepts_json, concepts_auto, text_erased
                   FROM study_cards
                   WHERE owner = ? AND course_id = ? AND memory_id = ? AND forgotten = 0""",
                (access.owner, cid, memory_id),
            ).fetchone()
            last_attempt = conn.execute(
                """SELECT missing_concepts_json
                   FROM review_attempts
                   WHERE owner = ? AND memory_id = ?
                     AND (memory_version IS NULL OR memory_version = ?)
                   ORDER BY id DESC LIMIT 1""",
                (access.owner, memory_id, live.version),
            ).fetchone()
        finally:
            conn.close()

        if card_row is None:
            raise ValueError(f"Study card {memory_id!r} not found in active course {cid!r}")

        concepts_raw = _review_concepts(card_row, live.summary)
        concepts = [str(c) for c in concepts_raw] if isinstance(concepts_raw, list) else []
        masked_concepts = [f"{_mask_prefix(c)}({len(c)}字)" for c in concepts[:5]]

        missing_hints: list[str] = []
        if last_attempt is not None:
            miss_raw = json.loads(last_attempt["missing_concepts_json"])
            if isinstance(miss_raw, list):
                missing_hints = [f"{_mask_prefix(str(m))}({len(str(m))}字)" for m in miss_raw[:3]]

        canonical_key = str(card_row["canonical_key"])
        term_label = canonical_key
        glossary_hint = ""
        for entry in self.study.glossary.list_terms(
            access.owner,
            access.project,
            include_global=(access.project is None),
        ):
            if entry.canonical_key == canonical_key:
                term_label = entry.term
                if entry.definition_hint and _ensure_spoiler_free(
                    entry.definition_hint, live.summary, allowed_phrases=(entry.term,)
                ):
                    glossary_hint = entry.definition_hint
                break

        raw_question = str(card_row["raw_question"])
        prompt_ctx: dict[str, Any] = {
            "hint_level": int(hint_level),
            "canonical_key": canonical_key,
            "term_label": term_label,
            "lecture_id": sanitize_for_stateless_api(str(card_row["lecture_id"])).sanitized_text,
            "source_ref": sanitize_for_stateless_api(str(card_row["source_ref"])).sanitized_text,
            "question": sanitize_for_stateless_api(raw_question).sanitized_text,
            "concept_count": len(concepts),
            "masked_concept_hints": masked_concepts if hint_level >= 2 else [],
            "missing_concept_hints": missing_hints if hint_level >= 2 else [],
            "glossary_hint": glossary_hint if hint_level >= 3 else "",
        }

        hint_text = str(self.draft_provider.generate_hint(prompt_ctx)).strip()
        allowed_phrases = (raw_question, term_label, canonical_key)
        guardrail_fallback = False
        if not hint_text or not _ensure_spoiler_free(hint_text, live.summary, allowed_phrases=allowed_phrases):
            hint_text = LocalHeuristicDraftProvider().generate_hint(prompt_ctx)
            guardrail_fallback = True

        return {
            "memory_id": memory_id,
            "hint_level": int(hint_level),
            "hint_text": hint_text,
            "guardrail_active": True,
            "answer_hidden": True,
            "guardrail_fallback": guardrail_fallback,
            "provider_origin": "local_heuristic" if guardrail_fallback else self._provider_origin(),
        }
