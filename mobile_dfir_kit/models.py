"""Core dataclasses for Mobile-DFIR-Kit cases, partitions, artifacts, and reports."""

from dataclasses import asdict, dataclass, field
from typing import Any


class SerializableMixin:
    """Mixin providing dictionary serialization for dataclass models."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)  # type: ignore[arg-type]


@dataclass
class DeviceProfile(SerializableMixin):
    """Logical device telemetry and security state collected via ADB."""

    serial: str
    manufacturer: str
    model: str
    soc_hardware: str
    android_version: str
    security_patch: str
    crypto_type: str
    crypto_state: str
    verified_boot_state: str
    selinux_mode: str
    debuggable: str
    airplane_mode_on: bool
    warnings: list[str] = field(default_factory=list)


@dataclass
class GptPartition(SerializableMixin):
    """Decoded GUID Partition Table entry."""

    index: int
    name: str
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    size_bytes: int
    attributes: int


@dataclass
class GptTable(SerializableMixin):
    """Parsed GUID Partition Table header and partition entries."""

    sector_size: int
    disk_guid: str
    last_usable_lba: int
    header_crc_verified: bool
    array_crc_verified: bool
    partitions: list[GptPartition] = field(default_factory=list)


@dataclass
class DumpAnalysis(SerializableMixin):
    """Entropy and structural summary for a raw binary partition dump."""

    file_name: str
    size_bytes: int
    sha256: str
    shannon_entropy: float
    unique_bytes: int
    non_zero_bytes: int
    non_ff_bytes: int
    last_byte: int | None
    classification: str


@dataclass
class BromCollectionResult(SerializableMixin):
    """Summary of low-level MediaTek BootROM acquisition via mtkclient."""

    gpt: GptTable | None = None
    dumps: list[DumpAnalysis] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ArtifactEntry(SerializableMixin):
    """Metadata summary for an acquired user/shared-storage artifact."""

    rel_path: str
    size_bytes: int
    mtime_utc: str
    sha256: str
    exif_datetime: str | None = None
    sqlite_tables: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


@dataclass
class TimelineEvent(SerializableMixin):
    """Timestamped forensic event from logs or pulled artifacts."""

    timestamp: str
    source: str
    detail: str


@dataclass
class SecurityFinding(SerializableMixin):
    """Single security posture check result and mitigation guidance."""

    severity: str
    control: str
    status: str
    detail: str
    recommendation: str


@dataclass
class SecurityAssessment(SerializableMixin):
    """Aggregated security posture score and threat-model findings."""

    score: int
    findings: list[SecurityFinding] = field(default_factory=list)


@dataclass
class CustodyRecord(SerializableMixin):
    """Single immutable evidence entry in the SHA-256 Chain of Custody manifest."""

    rel_path: str
    sha256: str
    size_bytes: int


@dataclass
class CustodyVerificationResult(SerializableMixin):
    """Verification outcome against a Chain of Custody manifest."""

    valid: bool
    matched: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


@dataclass
class CaseReport(SerializableMixin):
    """Complete DFIR investigation and security evaluation report."""

    case_id: str
    generated_at: str
    device: DeviceProfile | None = None
    gpt: GptTable | None = None
    dumps: list[DumpAnalysis] = field(default_factory=list)
    artifacts: list[ArtifactEntry] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    security: SecurityAssessment | None = None
    custody: CustodyVerificationResult | None = None
