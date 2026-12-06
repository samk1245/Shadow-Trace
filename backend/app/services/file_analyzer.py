"""Zero-execution static file analyzer: magic bytes, entropy, macros, archives, and SHA-256 intel."""

import hashlib
import io
import math
import os
import re
import uuid
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

import httpx
from fastapi import Request, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import BadRequestError, ShadowTraceError
from app.models.analyses import FileAnalysis
from app.schemas.file_email_analysis import (
    AnalysisIndicator,
    FileAnalysisResponse,
    FileMetadataSummary,
)
from app.schemas.url_analysis import IntelVerification
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ioc_utils import classify_risk_score, severity_from_score, upsert_threat_indicator
from app.services.threat_intel import verify_hash_threat_intel

_EXECUTABLE_EXTS = {
    ".exe",
    ".dll",
    ".scr",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".msp",
    ".jar",
    ".apk",
    ".elf",
    ".sh",
    ".lnk",
    ".iso",
    ".img",
}
_MACRO_OFFICE_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
_ARCHIVE_EXTS = {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
_BIDI_CHARS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_URL_RE = re.compile(r"https?://[^\s<>\"'()]{4,240}", re.IGNORECASE)

_SCRIPT_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("powershell_encoded", re.compile(rb"(?i)(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}")),
    ("powershell_iex", re.compile(rb"(?i)(?:invoke-expression|\biex\b|downloadstring|net\.webclient)")),
    ("wscript_shell", re.compile(rb"(?i)(?:wscript\.shell|shell\.application|activexobject|createobject)")),
    ("lolbin_execution", re.compile(rb"(?i)(?:cmd\.exe|powershell\.exe|mshta\.exe|rundll32|regsvr32|certutil\s+-urlcache)")),
    ("html_script_tag", re.compile(rb"(?i)<script[\s>]|onerror\s*=|onload\s*=|document\.write\(")),
    ("js_obfuscation", re.compile(rb"(?i)(?:eval\(|fromcharcode|atob\(|unescape\()")),
]
_MACRO_PATTERNS = [b"AutoOpen", b"AutoExec", b"Document_Open", b"Workbook_Open", b"VBA", b"Macros", b"Shell"]

_EXPECTED_MAGIC_BY_EXT: dict[str, set[str]] = {
    ".pdf": {"pdf"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".zip": {"zip"},
    ".docx": {"zip", "ooxml"},
    ".xlsx": {"zip", "ooxml"},
    ".pptx": {"zip", "ooxml"},
    ".docm": {"zip", "ooxml"},
    ".xlsm": {"zip", "ooxml"},
    ".doc": {"ole2"},
    ".xls": {"ole2"},
    ".ppt": {"ole2"},
    ".rtf": {"rtf"},
    ".txt": {"text"},
    ".csv": {"text"},
    ".log": {"text"},
    ".json": {"text"},
    ".eml": {"text"},
    ".exe": {"pe_executable"},
    ".dll": {"pe_executable"},
    ".scr": {"pe_executable"},
}


@dataclass(slots=True)
class MagicSignature:
    kind: str
    magic_type: str
    detected_mime: str
    is_executable: bool = False


def sanitize_filename(raw_filename: str) -> tuple[str, str, bool, bool]:
    """Sanitize uploaded filename and check for double extensions or bidi overrides."""
    raw = (raw_filename or "unnamed_upload.bin").replace("\x00", "")
    has_bidi = any(ch in _BIDI_CHARS for ch in raw)
    # Strip any Windows or POSIX directory components
    base = PureWindowsPath(PurePosixPath(raw).name).name
    for ch in _BIDI_CHARS:
        base = base.replace(ch, "")
    sanitized = _SAFE_FILENAME_RE.sub("_", base).strip("._") or "unnamed_upload"
    sanitized = sanitized[:240]

    parts = [p.lower() for p in base.split(".") if p]
    declared_ext = f".{parts[-1]}" if len(parts) >= 2 else ""
    if len(declared_ext) > 32:
        declared_ext = declared_ext[:32]

    double_extension = False
    if len(parts) >= 3:
        final_ext = f".{parts[-1]}"
        prior_ext = f".{parts[-2]}"
        if final_ext in _EXECUTABLE_EXTS and prior_ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png"}:
            double_extension = True

    return sanitized, declared_ext, double_extension, has_bidi


def compute_byte_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    sample = data[:524_288]  # Bound entropy calculation for large uploads
    counts = Counter(sample)
    length = len(sample)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def detect_magic_signature(data: bytes, declared_ext: str) -> MagicSignature:
    """Identify true file format from leading magic bytes without executing anything."""
    head = data[:512]
    stripped = head.lstrip()

    if head.startswith(b"MZ"):
        return MagicSignature("pe_executable", "PE/COFF Windows Executable (MZ)", "application/vnd.microsoft.portable-executable", is_executable=True)
    if head.startswith(b"\x7fELF"):
        return MagicSignature("elf_executable", "ELF Binary Executable", "application/x-elf", is_executable=True)
    if head[:4] in {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"}:
        return MagicSignature("macho_executable", "Mach-O Binary", "application/x-mach-binary", is_executable=True)
    if head.startswith(b"%PDF-"):
        return MagicSignature("pdf", "PDF Document (%PDF-)", "application/pdf")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return MagicSignature("png", "PNG Image", "image/png")
    if head.startswith(b"\xff\xd8\xff"):
        return MagicSignature("jpeg", "JPEG Image", "image/jpeg")
    if head.startswith((b"GIF87a", b"GIF89a")):
        return MagicSignature("gif", "GIF Image", "image/gif")
    if head.startswith(b"PK\x03\x04"):
        if declared_ext in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}:
            return MagicSignature("ooxml", "OOXML Office Archive (PKZIP)", "application/vnd.openxmlformats-officedocument")
        return MagicSignature("zip", "ZIP Archive (PK\\x03\\x04)", "application/zip")
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return MagicSignature("ole2", "OLE2 Compound Document (MS Office)", "application/x-ole-storage")
    if head.startswith(b"\x1f\x8b"):
        return MagicSignature("gzip", "GZIP Compressed Archive", "application/gzip")
    if head.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return MagicSignature("rar", "RAR Archive", "application/vnd.rar")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return MagicSignature("7z", "7-Zip Archive", "application/x-7z-compressed")
    if head.startswith(b"{\\rtf"):
        return MagicSignature("rtf", "Rich Text Format (RTF)", "application/rtf")
    if stripped.lower().startswith((b"<!doctype html", b"<html", b"<script")):
        return MagicSignature("html", "HTML / Script Markup", "text/html")
    if stripped.lower().startswith(b"<svg"):
        return MagicSignature("svg", "SVG Vector Markup", "image/svg+xml")
    if stripped.lower().startswith(b"<?xml"):
        return MagicSignature("xml", "XML Document", "application/xml")
    if stripped.startswith(b"#!"):
        return MagicSignature("script", "Executable Shell/Script Shebang (#!)", "text/x-shellscript", is_executable=True)

    # Heuristic text check (no NUL bytes and predominantly printable UTF-8/whitespace)
    sample = data[:4096]
    if b"\x00" not in sample:
        try:
            decoded = sample.decode("utf-8")
            printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
            if len(decoded) == 0 or (printable / len(decoded)) >= 0.92:
                mime = "message/rfc822" if declared_ext == ".eml" else "text/plain"
                return MagicSignature("text", "UTF-8 / ASCII Plain Text", mime)
        except UnicodeDecodeError:
            pass

    return MagicSignature("binary", "Unidentified Binary Blob", "application/octet-stream")


def _inspect_zip_archive_safely(data: bytes) -> tuple[int | None, list[str], bool, bool, list[str]]:
    """Inspect ZIP central directory metadata strictly in memory without extraction."""
    suspicious_entries: list[str] = []
    macro_hits: list[str] = []
    encrypted = False
    zip_bomb = False
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            total_uncompressed = 0
            for info in infos[:500]:
                total_uncompressed += info.file_size
                if info.flag_bits & 0x1:
                    encrypted = True
                lower_name = info.filename.lower()
                _, ext = os.path.splitext(lower_name)
                if ext in _EXECUTABLE_EXTS:
                    suspicious_entries.append(info.filename[:120])
                if "vbaproject.bin" in lower_name:
                    macro_hits.append("OOXML vbaProject.bin macro payload")
                if ".." in info.filename or info.filename.startswith(("/", "\\")):
                    suspicious_entries.append(f"path_traversal:{info.filename[:80]}")

            compressed_size = max(1, len(data))
            if total_uncompressed > 250 * 1024 * 1024 or (total_uncompressed / compressed_size) > 100:
                zip_bomb = True
            return len(infos), suspicious_entries[:15], encrypted, zip_bomb, macro_hits
    except zipfile.BadZipFile:
        return None, [], False, False, []


def _scan_static_content(data: bytes, magic: MagicSignature) -> tuple[list[str], list[str], list[str]]:
    """Scan bounded raw bytes for script payloads, macros, and embedded URLs."""
    bounded = data[:2_097_152]  # Inspect up to 2MB for string patterns
    script_hits: list[str] = []
    for label, pattern in _SCRIPT_PATTERNS:
        if pattern.search(bounded):
            script_hits.append(label)

    macro_hits: list[str] = []
    if magic.kind in {"ole2", "rtf", "ooxml", "zip"}:
        found_macros = [pat.decode("ascii") for pat in _MACRO_PATTERNS if pat in bounded]
        if len(found_macros) >= 2:
            macro_hits.extend(found_macros)

    embedded_urls: list[str] = []
    try:
        text_view = bounded.decode("utf-8", errors="ignore")
        seen: set[str] = set()
        for match in _URL_RE.findall(text_view):
            cleaned = match.rstrip(".,;)]}\"'")
            if cleaned not in seen:
                seen.add(cleaned)
                embedded_urls.append(cleaned)
            if len(embedded_urls) >= 15:
                break
    except Exception:
        pass

    return script_hits, macro_hits, embedded_urls


async def read_upload_bounded(upload: UploadFile, max_bytes: int) -> tuple[str, bytes]:
    """Stream an uploaded file safely into memory while strictly enforcing byte size limits."""
    filename = upload.filename or "unnamed_upload.bin"
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65_536

    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ShadowTraceError(
                f"Uploaded file exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
                code="payload_too_large",
                status_code=413,
            )
        chunks.append(chunk)

    data = b"".join(chunks)
    if not data:
        raise BadRequestError("Uploaded file is empty (0 bytes).")
    return filename, data


def _evaluate_file_risk(
    *,
    declared_ext: str,
    double_extension: bool,
    has_bidi: bool,
    magic: MagicSignature,
    entropy: float,
    extension_mismatch: bool,
    script_hits: list[str],
    macro_hits: list[str],
    archive_suspicious: list[str],
    archive_encrypted: bool,
    zip_bomb: bool,
    embedded_urls: list[str],
    intel: IntelVerification,
) -> tuple[int, str, list[AnalysisIndicator]]:
    indicators: list[AnalysisIndicator] = []

    if extension_mismatch:
        indicators.append(
            AnalysisIndicator(
                code="extension_magic_mismatch",
                label="Extension vs Magic-Byte Mismatch",
                category="spoofing",
                severity="critical",
                weight=42,
                evidence=f"declared={declared_ext or 'none'}, magic={magic.magic_type}",
                detail="File extension does not match its true binary/text header signature—common malware masquerading technique.",
            )
        )

    if double_extension:
        indicators.append(
            AnalysisIndicator(
                code="double_extension_spoof",
                label="Double-Extension Filename Masquerading",
                category="spoofing",
                severity="high",
                weight=32,
                evidence=f"declared={declared_ext}",
                detail="Filename chains a benign document extension before an executable/script extension.",
            )
        )

    if has_bidi:
        indicators.append(
            AnalysisIndicator(
                code="unicode_bidi_override",
                label="Unicode Bidi Filename Spoofing",
                category="spoofing",
                severity="critical",
                weight=40,
                evidence="RLO/bidi control character detected",
                detail="Filename contains right-to-left override control characters designed to visually disguise the true extension.",
            )
        )

    if magic.is_executable or declared_ext in _EXECUTABLE_EXTS:
        indicators.append(
            AnalysisIndicator(
                code="executable_or_script_format",
                label="Executable or Active Script File Type",
                category="static_structure",
                severity="high",
                weight=28,
                evidence=f"{magic.magic_type} ({declared_ext or 'no ext'})",
                detail="File is a native executable, library, or OS script that can execute code if launched.",
            )
        )

    if macro_hits or declared_ext in _MACRO_OFFICE_EXTS:
        indicators.append(
            AnalysisIndicator(
                code="office_macro_payload",
                label="Embedded Office Macro / VBA Indicators",
                category="static_structure",
                severity="high",
                weight=30,
                evidence=", ".join(macro_hits[:5]) or declared_ext,
                detail="Document contains VBA macro structures or auto-execution keywords.",
            )
        )

    if script_hits:
        indicators.append(
            AnalysisIndicator(
                code="suspicious_script_patterns",
                label="Suspicious Script / LOLBin Command Patterns",
                category="static_content",
                severity="high",
                weight=min(36, 16 + len(script_hits) * 8),
                evidence=", ".join(script_hits[:6]),
                detail="Static byte scan detected encoded PowerShell, shell execution APIs, or obfuscated script blocks.",
            )
        )

    if archive_suspicious:
        indicators.append(
            AnalysisIndicator(
                code="archive_nested_executables",
                label="Archive Contains Executable or Traversal Entries",
                category="archive",
                severity="high",
                weight=30,
                evidence=", ".join(archive_suspicious[:4]),
                detail="ZIP/OOXML container includes nested executables, scripts, or unsafe path sequences.",
            )
        )

    if zip_bomb:
        indicators.append(
            AnalysisIndicator(
                code="zip_bomb_compression_ratio",
                label="Extreme Archive Compression Ratio (Zip-Bomb Risk)",
                category="archive",
                severity="high",
                weight=28,
                evidence="Uncompressed size >100x compressed size",
                detail="Archive expands disproportionately relative to compressed bytes.",
            )
        )

    if archive_encrypted:
        indicators.append(
            AnalysisIndicator(
                code="encrypted_archive",
                label="Password-Protected / Encrypted Archive",
                category="archive",
                severity="medium",
                weight=14,
                evidence="Encrypted ZIP entry flag set",
                detail="Encrypted archives are frequently used to evade static email/gateway content scanners.",
            )
        )

    if entropy >= 7.25 and magic.kind not in {"png", "jpeg", "gif", "zip", "ooxml", "gzip", "rar", "7z"}:
        indicators.append(
            AnalysisIndicator(
                code="high_shannon_entropy",
                label="High Byte Entropy (Packed / Encrypted Payload)",
                category="static_structure",
                severity="medium",
                weight=18,
                evidence=f"entropy={entropy} bits/byte",
                detail="Unusually random byte distribution suggests packing, encryption, or obfuscated shellcode.",
            )
        )

    if embedded_urls and magic.kind in {"pdf", "html", "svg", "ole2", "text", "xml"}:
        indicators.append(
            AnalysisIndicator(
                code="embedded_urls_present",
                label="Embedded External URLs Extracted",
                category="static_content",
                severity="low",
                weight=6,
                evidence=f"{len(embedded_urls)} URL(s) found",
                detail="File references external URLs; verify targets in URL Analyzer before opening.",
            )
        )

    if intel.verdict == "malicious":
        indicators.append(
            AnalysisIndicator(
                code="hash_intel_malicious",
                label="Confirmed External Hash Threat Match",
                category="external_intel",
                severity="critical",
                weight=55,
                evidence=f"{intel.detections} engine detection(s)",
                detail=intel.summary,
            )
        )
    elif intel.verdict == "suspicious":
        indicators.append(
            AnalysisIndicator(
                code="hash_intel_suspicious",
                label="Suspicious External Hash Match",
                category="external_intel",
                severity="high",
                weight=25,
                evidence=f"{intel.detections} engine detection(s)",
                detail=intel.summary,
            )
        )

    raw_score = sum(ind.weight for ind in indicators)
    if intel.confirmed_malicious:
        raw_score = max(raw_score, 88)
    risk_score = min(100, raw_score)
    classification = classify_risk_score(risk_score)
    return risk_score, classification, indicators


def file_record_to_response(
    record: FileAnalysis,
    *,
    intel: IntelVerification | None = None,
) -> FileAnalysisResponse:
    """Map persisted FileAnalysis ORM model to FileAnalysisResponse."""
    meta = FileMetadataSummary.model_validate(record.metadata_summary or {})
    indicators = [AnalysisIndicator.model_validate(item) for item in (record.indicators or [])]
    intel_obj = intel or IntelVerification(
        verdict=record.intel_verdict,  # type: ignore[arg-type]
        confirmed_malicious=record.intel_verdict == "malicious",
        detections=record.intel_detections,
        summary=f"Recorded hash intelligence verdict: {record.intel_verdict}.",
        providers=[],
    )
    return FileAnalysisResponse(
        id=record.id,
        workspace_id=record.workspace_id,
        original_filename=record.original_filename,
        sanitized_filename=record.sanitized_filename,
        declared_extension=record.declared_extension,
        detected_mime=record.detected_mime,
        magic_type=record.magic_type,
        file_size_bytes=record.file_size_bytes,
        sha256_hash=record.sha256_hash,
        md5_hash=record.md5_hash,
        risk_score=record.risk_score,
        classification=record.classification,  # type: ignore[arg-type]
        metadata_summary=meta,
        indicators=indicators,
        intel_verification=intel_obj,
        explanation=record.explanation,
        recommended_action=record.recommended_action,
        created_at=ensure_utc(record.created_at),
    )


async def analyze_and_persist_file(
    db: AsyncSession,
    *,
    filename: str,
    data: bytes,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    settings: Settings,
    request: Request | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FileAnalysisResponse:
    """Perform zero-execution static file inspection, hash intel check, and persist record."""
    if not data:
        raise BadRequestError("File payload cannot be empty.")

    sanitized_name, declared_ext, double_ext, has_bidi = sanitize_filename(filename)
    sha256_hash = hashlib.sha256(data).hexdigest()
    md5_hash = hashlib.md5(data, usedforsecurity=False).hexdigest()
    entropy = compute_byte_entropy(data)
    magic = detect_magic_signature(data, declared_ext)

    expected_kinds = _EXPECTED_MAGIC_BY_EXT.get(declared_ext)
    extension_mismatch = bool(expected_kinds and magic.kind not in expected_kinds)

    archive_count: int | None = None
    archive_suspicious: list[str] = []
    archive_encrypted = False
    zip_bomb = False
    archive_macros: list[str] = []
    if magic.kind in {"zip", "ooxml"} or declared_ext in _ARCHIVE_EXTS:
        archive_count, archive_suspicious, archive_encrypted, zip_bomb, archive_macros = (
            _inspect_zip_archive_safely(data)
        )

    script_hits, content_macros, embedded_urls = _scan_static_content(data, magic)
    macro_hits = sorted(set([*archive_macros, *content_macros]))

    intel = await verify_hash_threat_intel(sha256_hash, settings, client=http_client)

    risk_score, classification, indicators = _evaluate_file_risk(
        declared_ext=declared_ext,
        double_extension=double_ext,
        has_bidi=has_bidi,
        magic=magic,
        entropy=entropy,
        extension_mismatch=extension_mismatch,
        script_hits=script_hits,
        macro_hits=macro_hits,
        archive_suspicious=archive_suspicious,
        archive_encrypted=archive_encrypted,
        zip_bomb=zip_bomb,
        embedded_urls=embedded_urls,
        intel=intel,
    )

    if not indicators:
        explanation = (
            f"Static non-executing analysis of '{sanitized_name}' ({magic.magic_type}, {len(data)} bytes) "
            f"found no spoofing, macro, script, or external hash threat indicators (risk {risk_score}/100)."
        )
        recommended_action = (
            "No static malware signatures or structural anomalies detected. Verify provenance before "
            "sharing or opening unexpected attachments."
        )
    else:
        top_labels = ", ".join(ind.label for ind in indicators[:4])
        explanation = (
            f"File '{sanitized_name}' (SHA-256 {sha256_hash[:12]}...) scored {risk_score}/100 "
            f"({classification}) across {len(indicators)} static indicator(s): {top_labels}. "
            f"Hash intel status: {intel.verdict}."
        )
        if classification == "malicious":
            recommended_action = (
                "Quarantine and delete this file immediately without opening or extracting it. "
                "Block its SHA-256 hash across endpoint/email controls and scan any host that touched it."
            )
        elif classification == "suspicious":
            recommended_action = (
                "Do not execute or enable macros/active content. Inspect inside an isolated sandbox or "
                "confirm directly with the purported sender via an out-of-band channel."
            )
        else:
            recommended_action = (
                "Low static risk detected. Confirm you expected this file before opening."
            )

    metadata_summary = FileMetadataSummary(
        shannon_entropy=entropy,
        extension_magic_mismatch=extension_mismatch,
        double_extension_detected=double_ext,
        has_unicode_bidi_override=has_bidi,
        executable_format=magic.is_executable,
        script_indicators=script_hits,
        embedded_urls=embedded_urls,
        archive_entry_count=archive_count,
        archive_suspicious_entries=archive_suspicious,
        archive_encrypted=archive_encrypted,
        macro_indicators=macro_hits,
        extra={"zip_bomb_risk": zip_bomb},
    )

    record = FileAnalysis(
        workspace_id=workspace_id,
        user_id=user_id,
        original_filename=(filename or "unnamed_upload.bin")[:255],
        sanitized_filename=sanitized_name[:255],
        declared_extension=(declared_ext or "none")[:32],
        detected_mime=magic.detected_mime[:128],
        magic_type=magic.magic_type[:128],
        file_size_bytes=len(data),
        sha256_hash=sha256_hash,
        md5_hash=md5_hash,
        risk_score=risk_score,
        classification=classification,
        intel_verdict=intel.verdict,
        intel_detections=intel.detections,
        metadata_summary=metadata_summary.model_dump(mode="json"),
        indicators=[ind.model_dump(mode="json") for ind in indicators],
        explanation=explanation,
        recommended_action=recommended_action,
    )
    db.add(record)
    await db.flush()

    if classification != "benign" or intel.confirmed_malicious:
        await upsert_threat_indicator(
            db,
            workspace_id=workspace_id,
            user_id=user_id,
            ioc_type="sha256",
            ioc_value=sha256_hash,
            category="suspicious_or_malicious_file",
            severity=severity_from_score(risk_score, classification),
            confidence=risk_score / 100.0,
            source="external_intel" if intel.confirmed_malicious else "static_heuristic",
            is_confirmed_malicious=intel.confirmed_malicious,
            tags=["file-analyzer", classification, magic.kind],
            notes=f"File: {sanitized_name} ({magic.magic_type})",
        )

    await correlate_workspace_threats(db, workspace_id=workspace_id, actor_user_id=user_id)
    await record_audit_event(
        db,
        action="analysis.file",
        resource_type="file_analysis",
        resource_id=str(record.id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={
            "sanitized_filename": sanitized_name,
            "sha256": sha256_hash,
            "magic_type": magic.magic_type,
            "classification": classification,
            "risk_score": risk_score,
        },
    )
    await db.commit()
    await db.refresh(record)
    return file_record_to_response(record, intel=intel)
