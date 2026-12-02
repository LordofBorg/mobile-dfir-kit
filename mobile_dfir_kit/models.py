"""Data contracts for Mobile-DFIR-Kit (pure dataclasses + JSON serialization)."""

from dataclasses import asdict, dataclass, field
from typing import Any


class SerializableMixin:
    """Mixin providing dictionary serialization for dataclass models."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)  # type: ignore[arg-type]


@dataclass
class DeviceProfile(SerializableMixin):
    """Logical device telemetry and security configuration collected via ADB."""

    serial: str
    manufacturer: str
    model: str
    soc_hardware: str
    soc_model: str = "unknown"
    abi: str = "unknown"
    android_version: str = "unknown"
    security_patch: str = "unknown"
    build_display: str = "unknown"
    flash_locked: str = "unknown"
    verified_boot_state: str = "unknown"
    selinux_mode: str = "unknown"
    crypto_type: str = "unknown"
    crypto_state: str = "unknown"
    debuggable: str = "unknown"
    airplane_mode_on: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class BromPartitionDump(SerializableMixin):
    """Metadata of a single partition extracted via MediaTek BROM."""

    name: str
    start_byte: int
    size_bytes: int
    output_path: str


@dataclass
class BromAcquisition(SerializableMixin):
    """Hardware configuration and extraction summary from MediaTek BROM."""

    hw_code: str = "unknown"
    chip_name: str = "unknown"
    target_config_hex: str = "unknown"
    sbc: bool | None = None
    sla: bool | None = None
    daa: bool | None = None
    mem_read_auth: bool | None = None
    mem_write_auth: bool | None = None
    cmd_c8_blocked: bool | None = None
    exploit_used: str = "none"
    bypass_succeeded: bool = False
    emmc_id: str = "unknown"
    emmc_cid: str = "unknown"
    emmc_user_size_bytes: int = 0
    ptype: str = "kamakiri"
    sector_size: int = 512
    preloader_path: str | None = None
    gpt_bin_path: str | None = None
    extracted_partitions: list[BromPartitionDump] = field(default_factory=list)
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
    """Entropy, zero-ratio, and magic-signature summary for a binary dump."""

    file_name: str
    size_bytes: int
    sha256: str
    shannon_entropy: float
    zero_ratio: float
    classification: str
    signatures_found: list[str] = field(default_factory=list)


@dataclass
class ArtifactEntry(SerializableMixin):
    """Metadata summary for a pulled storage artifact."""

    rel_path: str
    size_bytes: int
    sha256: str
    extension: str
    mtime_utc: str
    exif_timestamp_utc: str | None = None
    camera_model: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class TimelineEvent(SerializableMixin):
    """Single chronological event strictly formatted in ISO-8601 UTC."""

    timestamp_utc: str
    source: str
    detail: str


@dataclass
class SecurityCheckRow(SerializableMixin):
    """Fact-based verification row for a single security layer control."""

    layer: str
    control: str
    status: str
    evidence: str


@dataclass
class SecurityAssessment(SerializableMixin):
    """Three-layer security verification matrix and cross-layer note."""

    checks: list[SecurityCheckRow] = field(default_factory=list)
    cross_layer_observation: str = ""


@dataclass
class CustodyRecord(SerializableMixin):
    """Single immutable evidence entry in manifest.sha256.json."""

    rel_path: str
    size_bytes: int
    sha256: str
    captured_at_utc: str
    source: str
    method: str


@dataclass
class CustodyFileStatus(SerializableMixin):
    """Per-file Chain of Custody verification outcome."""

    rel_path: str
    size_bytes: int
    sha256: str
    status: str
    source: str = ""
    method: str = ""


@dataclass
class CustodyVerificationResult(SerializableMixin):
    """Verification outcome against manifest.sha256.json."""

    valid: bool
    verified: list[str] = field(default_factory=list)
    mismatch: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    files: list[CustodyFileStatus] = field(default_factory=list)


@dataclass
class CaseReport(SerializableMixin):
    """Complete forensic acquisition and verification report."""

    case_id: str
    generated_at_utc: str
    tool_version: str
    device: DeviceProfile | None = None
    brom: BromAcquisition | None = None
    gpt: GptTable | None = None
    dumps: list[DumpAnalysis] = field(default_factory=list)
    artifacts: list[ArtifactEntry] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    security: SecurityAssessment | None = None
    custody: CustodyVerificationResult | None = None
