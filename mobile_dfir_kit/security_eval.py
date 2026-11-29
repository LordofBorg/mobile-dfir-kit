"""DFIR threat model and security posture evaluator for Android devices."""

from mobile_dfir_kit.models import (
    DeviceProfile,
    DumpAnalysis,
    GptTable,
    SecurityAssessment,
    SecurityFinding,
)


def evaluate_security(
    profile: DeviceProfile | None,
    gpt: GptTable | None = None,
    dumps: list[DumpAnalysis] | None = None,
) -> SecurityAssessment:
    """Evaluate device security posture and extraction attack surface (0-100 score)."""
    findings: list[SecurityFinding] = []
    score = 100
    dump_list = dumps or []

    if profile is not None:
        if profile.airplane_mode_on:
            findings.append(
                SecurityFinding(
                    severity="info",
                    control="Forensic RF Isolation (Airplane Mode)",
                    status="PASS",
                    detail="Airplane Mode is enabled; remote wipe and network state mutation are mitigated.",
                    recommendation="Maintain RF isolation or Faraday shielding throughout acquisition.",
                )
            )
        else:
            score -= 10
            findings.append(
                SecurityFinding(
                    severity="medium",
                    control="Forensic RF Isolation (Airplane Mode)",
                    status="FAIL",
                    detail="Airplane Mode is disabled during triage.",
                    recommendation="Enable Airplane Mode immediately before forensic acquisition per ISO/IEC 27037.",
                )
            )

        if profile.crypto_type == "file" and profile.crypto_state == "encrypted":
            findings.append(
                SecurityFinding(
                    severity="info",
                    control="Data-at-Rest Encryption (FBE)",
                    status="PASS",
                    detail="File-Based Encryption (FBE) is active; userdata keys remain hardware-bound in TEE.",
                    recommendation="Keep lockscreen PIN/biometrics enabled to preserve BFU/AFU key protection.",
                )
            )
        else:
            score -= 25
            findings.append(
                SecurityFinding(
                    severity="high",
                    control="Data-at-Rest Encryption (FBE)",
                    status="FAIL",
                    detail=f"Unexpected crypto state (type={profile.crypto_type}, state={profile.crypto_state}).",
                    recommendation="Enforce hardware-backed File-Based Encryption (FBE).",
                )
            )

        if profile.verified_boot_state.lower() == "green":
            findings.append(
                SecurityFinding(
                    severity="info",
                    control="Verified Boot Integrity",
                    status="PASS",
                    detail="Verified Boot state is 'green' (locked bootloader, signed boot chain).",
                    recommendation="Keep bootloader locked on production devices.",
                )
            )
        else:
            score -= 15
            findings.append(
                SecurityFinding(
                    severity="medium",
                    control="Verified Boot Integrity",
                    status="WARN",
                    detail=f"Verified Boot state is '{profile.verified_boot_state}'.",
                    recommendation="Verify bootloader lock status and AVB chain integrity.",
                )
            )

        if profile.selinux_mode.lower() == "enforcing":
            findings.append(
                SecurityFinding(
                    severity="info",
                    control="SELinux Mandatory Access Control",
                    status="PASS",
                    detail="SELinux is running in Enforcing mode.",
                    recommendation="Do not allow permissive kernel builds in production.",
                )
            )
        else:
            score -= 15
            findings.append(
                SecurityFinding(
                    severity="high",
                    control="SELinux Mandatory Access Control",
                    status="FAIL",
                    detail=f"SELinux mode is '{profile.selinux_mode}'.",
                    recommendation="Restore SELinux Enforcing policy.",
                )
            )

        # Authorized ADB in unlocked (AFU) state exposes logical telemetry & shared storage
        score -= 15
        findings.append(
            SecurityFinding(
                severity="medium",
                control="Logical ADB / AFU Attack Surface",
                status="EXPOSED",
                detail=(
                    f"USB Debugging (ADB) is authorized in unlocked AFU state "
                    f"(ro.debuggable={profile.debuggable})."
                ),
                recommendation="Disable USB Debugging when idle and require strong lockscreen authentication.",
            )
        )

    if gpt is not None or dump_list:
        score -= 20
        unencrypted = [d.file_name for d in dump_list if d.classification != "compressed_or_encrypted"]
        part_count = len(gpt.partitions) if gpt else 0
        detail = (
            f"Physical BootROM (BROM) / GPT layout accessible ({part_count} partitions parsed; "
            f"unencrypted service dumps: {', '.join(unencrypted) if unencrypted else 'none'})."
        )
        findings.append(
            SecurityFinding(
                severity="high",
                control="Hardware BROM / Test-Point Exposure",
                status="EXPOSED",
                detail=detail,
                recommendation=(
                    "Enable SoC Secure Boot / BROM SLA/DAA authentication and protect physical PCB test-points."
                ),
            )
        )

    return SecurityAssessment(score=max(0, score), findings=findings)
