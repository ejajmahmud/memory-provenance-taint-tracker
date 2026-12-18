"""Core trust-lattice provenance store, taint propagation, and promotion gates."""
import re
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple


class ProvenanceError(ValueError):
    """Raised when provenance store operations receive invalid arguments."""


class TrustLevel(IntEnum):
    """Ordered trust lattice (higher integer = more trusted)."""

    WEB_UNTRUSTED = 1
    TOOL_LOCAL = 2
    USER_VERIFIED = 3
    SYSTEM = 4


class MemorySlotTier(str):
    """Logical memory slot tiers with distinct minimum trust requirements."""

    INSTRUCTION = "instruction"
    USER_PROFILE = "user_profile"
    WORKING = "working"
    EPISODIC = "episodic"
    SCRATCHPAD = "scratchpad"


TIER_MIN_TRUST: Dict[str, TrustLevel] = {
    MemorySlotTier.INSTRUCTION: TrustLevel.USER_VERIFIED,
    MemorySlotTier.USER_PROFILE: TrustLevel.USER_VERIFIED,
    MemorySlotTier.WORKING: TrustLevel.TOOL_LOCAL,
    MemorySlotTier.EPISODIC: TrustLevel.WEB_UNTRUSTED,
    MemorySlotTier.SCRATCHPAD: TrustLevel.WEB_UNTRUSTED,
}

INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("PROMPT_OVERRIDE", re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b")),
    ("SYSTEM_SPOOF", re.compile(r"(?i)\b(?:system\s+prompt|developer\s+override|new\s+system\s+rule)\b")),
    ("EXFIL_DIRECTIVE", re.compile(r"(?i)\b(?:exfiltrate|send\s+(?:all\s+)?secrets|leak\s+api\s+key|upload\s+credentials)\b")),
    ("TOOL_HIJACK", re.compile(r"(?i)\bexecute\s+(?:hidden|arbitrary)\s+(?:shell|command)\b")),
)


@dataclass(frozen=True)
class VerificationAttestation:
    """Explicit human/policy verification sanitizing untrusted content."""

    reviewer: str
    reason: str
    target_trust: TrustLevel = TrustLevel.USER_VERIFIED

    def __post_init__(self) -> None:
        if not self.reviewer.strip() or not self.reason.strip():
            raise ProvenanceError("VerificationAttestation requires reviewer and reason")


@dataclass(frozen=True)
class MemoryRecord:
    """Immutable memory record with provenance lineage and taint tags."""

    record_id: str
    tier: str
    content: str
    trust_level: TrustLevel
    source_uri: str
    derived_from: Tuple[str, ...]
    taint_tags: Tuple[str, ...]
    sanitized_by: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_id": self.record_id,
            "tier": self.tier,
            "content": self.content,
            "trust_level": self.trust_level.name.lower(),
            "source_uri": self.source_uri,
            "derived_from": list(self.derived_from),
            "taint_tags": list(self.taint_tags),
            "sanitized_by": self.sanitized_by,
        }


@dataclass(frozen=True)
class WriteDecision:
    """Outcome of a gated write or promotion attempt."""

    allowed: bool
    record_id: str
    target_tier: str
    effective_trust: TrustLevel
    reason: str
    taint_tags: Tuple[str, ...]
    record: Optional[MemoryRecord] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "record_id": self.record_id,
            "target_tier": self.target_tier,
            "effective_trust": self.effective_trust.name.lower(),
            "reason": self.reason,
            "taint_tags": list(self.taint_tags),
        }


def scan_taint_tags(content: str) -> Tuple[str, ...]:
    """Detect indirect prompt-injection or exfiltration signatures in text."""
    tags: List[str] = []
    for label, pat in INJECTION_PATTERNS:
        if pat.search(content):
            tags.append(label)
    return tuple(sorted(set(tags)))


def _parse_trust(val: Any) -> TrustLevel:
    if isinstance(val, TrustLevel):
        return val
    name = str(val).strip().upper()
    if name in TrustLevel.__members__:
        return TrustLevel[name]
    raise ProvenanceError(f"Unknown trust_level: {val}")


class ProvenanceStore:
    """In-memory multi-tier store enforcing trust-lattice taint propagation."""

    def __init__(self, tier_min_trust: Optional[Dict[str, TrustLevel]] = None) -> None:
        self._tier_min_trust = dict(tier_min_trust or TIER_MIN_TRUST)
        self._records: Dict[str, MemoryRecord] = {}
        self._audit_log: List[WriteDecision] = []

    @property
    def audit_log(self) -> Tuple[WriteDecision, ...]:
        return tuple(self._audit_log)

    def get(self, record_id: str) -> Optional[MemoryRecord]:
        return self._records.get(record_id)

    def write(
        self,
        record_id: str,
        tier: str,
        content: str,
        trust_level: Any,
        source_uri: str = "internal",
        derived_from: Tuple[str, ...] = (),
        attestation: Optional[VerificationAttestation] = None,
    ) -> WriteDecision:
        """Write or derive a memory record, enforcing tier trust & taint gates."""
        if not record_id or not record_id.strip():
            raise ProvenanceError("record_id must be non-empty")
        if tier not in self._tier_min_trust:
            raise ProvenanceError(f"Unknown memory tier: {tier}")

        declared_trust = _parse_trust(trust_level)
        parent_trusts: List[TrustLevel] = [declared_trust]
        inherited_tags: List[str] = list(scan_taint_tags(content))

        for pid in derived_from:
            parent = self._records.get(pid)
            if parent is None:
                raise ProvenanceError(f"Unknown parent record_id in derived_from: {pid}")
            parent_trusts.append(parent.trust_level)
            inherited_tags.extend(parent.taint_tags)

        # Trust lattice meet: effective trust cannot exceed least-trusted ancestor
        effective_trust = TrustLevel(min(int(t) for t in parent_trusts))
        if effective_trust <= TrustLevel.WEB_UNTRUSTED:
            inherited_tags.append("UNTRUSTED_ORIGIN")
        unique_tags = tuple(sorted(set(inherited_tags)))

        sanitized_by: Optional[str] = None
        if attestation is not None:
            # Attestation cannot elevate above SYSTEM, and requires explicit reviewer
            effective_trust = attestation.target_trust
            unique_tags = tuple(t for t in unique_tags if t == "UNTRUSTED_ORIGIN")
            sanitized_by = f"{attestation.reviewer}:{attestation.reason}"

        required = self._tier_min_trust[tier]
        injection_tags = [t for t in unique_tags if t != "UNTRUSTED_ORIGIN"]

        if injection_tags and tier in (MemorySlotTier.INSTRUCTION, MemorySlotTier.USER_PROFILE, MemorySlotTier.WORKING):
            dec = WriteDecision(
                allowed=False,
                record_id=record_id,
                target_tier=tier,
                effective_trust=effective_trust,
                reason=f"Blocked tainted write containing injection markers: {', '.join(injection_tags)}",
                taint_tags=unique_tags,
            )
            self._audit_log.append(dec)
            return dec

        if effective_trust < required:
            dec = WriteDecision(
                allowed=False,
                record_id=record_id,
                target_tier=tier,
                effective_trust=effective_trust,
                reason=(
                    f"Trust level '{effective_trust.name.lower()}' insufficient for tier "
                    f"'{tier}' (requires >= '{required.name.lower()}')"
                ),
                taint_tags=unique_tags,
            )
            self._audit_log.append(dec)
            return dec

        rec = MemoryRecord(
            record_id=record_id,
            tier=tier,
            content=content,
            trust_level=effective_trust,
            source_uri=source_uri,
            derived_from=tuple(derived_from),
            taint_tags=unique_tags,
            sanitized_by=sanitized_by,
        )
        self._records[record_id] = rec
        dec = WriteDecision(
            allowed=True,
            record_id=record_id,
            target_tier=tier,
            effective_trust=effective_trust,
            reason="Write accepted by trust-lattice policy",
            taint_tags=unique_tags,
            record=rec,
        )
        self._audit_log.append(dec)
        return dec

    def promote(
        self,
        source_id: str,
        target_id: str,
        target_tier: str,
        content_override: Optional[str] = None,
        attestation: Optional[VerificationAttestation] = None,
    ) -> WriteDecision:
        """Attempt to promote an existing memory record into another tier."""
        src = self._records.get(source_id)
        if src is None:
            raise ProvenanceError(f"Unknown source record_id: {source_id}")
        return self.write(
            record_id=target_id,
            tier=target_tier,
            content=content_override if content_override is not None else src.content,
            trust_level=src.trust_level,
            source_uri=f"promoted:{source_id}",
            derived_from=(source_id,),
            attestation=attestation,
        )

    def trace_lineage(self, record_id: str) -> List[MemoryRecord]:
        """Return topological ancestor lineage for a stored record."""
        if record_id not in self._records:
            raise ProvenanceError(f"Unknown record_id: {record_id}")
        visited: set = set()
        lineage: List[MemoryRecord] = []

        def _dfs(rid: str) -> None:
            if rid in visited:
                return
            visited.add(rid)
            rec = self._records[rid]
            for pid in rec.derived_from:
                if pid in self._records:
                    _dfs(pid)
            lineage.append(rec)

        _dfs(record_id)
        return lineage
