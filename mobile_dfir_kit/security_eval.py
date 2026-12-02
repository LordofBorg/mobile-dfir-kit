"""Fact-based three-layer security verification matrix (no subjective scoring)."""

from mobile_dfir_kit.models import (
    BromAcquisition,
    DeviceProfile,
    DumpAnalysis,
    GptTable,
    SecurityAssessment,
    SecurityCheckRow,
)

LAYER_OS = "OS / Userland (ADB)"
LAYER_BOOT = "Bootloader / AVB"
LAYER_BROM = "SoC Hardware (BROM)"


def evaluate_security(
    profile: DeviceProfile | None,
    brom: BromAcquisition | None = None,
    gpt: GptTable | None = None,
    dumps: list[DumpAnalysis] | None = None,
) -> SecurityAssessment:
    """Build a strictly fact-based 3-layer security matrix and cross-layer note."""
    checks: list[SecurityCheckRow] = []
    dump_list = dumps or []

    # 1. OS / Userland (ADB)
    if profile is None:
        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="File-Based Encryption (FBE)",
                status="NOT_TESTED",
                evidence="No ADB triage profile recorded.",
            )
        )
        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="SELinux & Kernel Block Access",
                status="NOT_TESTED",
                evidence="No ADB triage profile recorded.",
            )
        )
        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="RF Network Isolation (Airplane Mode)",
                status="NOT_TESTED",
                evidence="No ADB triage profile recorded.",
            )
        )
        checks.append(
            SecurityCheckRow(
                layer=LAYER_BOOT,
                control="Lock State & Verified Boot",
                status="NOT_TESTED",
                evidence="No ADB triage profile recorded.",
            )
        )
    else:
        fbe_ok = profile.crypto_state == "encrypted" and profile.crypto_type == "file"
        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="File-Based Encryption (FBE)",
                status="ENFORCED" if fbe_ok else "DISABLED",
                evidence=f"ro.crypto.state={profile.crypto_state}, ro.crypto.type={profile.crypto_type}",
            )
        )

        part_warn = next((w for w in profile.warnings if "/proc/partitions" in w), "")
        selinux_ok = profile.selinux_mode.lower() == "enforcing" and profile.debuggable == "0"
        se_evidence = f"getenforce={profile.selinux_mode}, ro.debuggable={profile.debuggable}"
        if part_warn:
            se_evidence += f"; {part_warn}"
        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="SELinux & Kernel Block Access",
                status="ENFORCED" if selinux_ok else "DISABLED",
                evidence=se_evidence,
            )
        )

        checks.append(
            SecurityCheckRow(
                layer=LAYER_OS,
                control="RF Network Isolation (Airplane Mode)",
                status="ENFORCED" if profile.airplane_mode_on else "DISABLED",
                evidence=f"settings global airplane_mode_on={'1' if profile.airplane_mode_on else '0'}",
            )
        )

        # 2. Bootloader / AVB
        vb_green = profile.verified_boot_state.lower() == "green"
        bl_locked = profile.flash_locked != "0"
        boot_ok = vb_green and bl_locked
        checks.append(
            SecurityCheckRow(
                layer=LAYER_BOOT,
                control="Lock State & Verified Boot",
                status="ENFORCED" if boot_ok else "DISABLED",
                evidence=(
                    f"ro.boot.flash.locked={profile.flash_locked}, "
                    f"ro.boot.verifiedbootstate={profile.verified_boot_state}"
                ),
            )
        )

    # 3. SoC Hardware (BROM)
    brom_bypassed = False
    if brom is not None:
        flags = f"SBC={brom.sbc}, SLA={brom.sla}, DAA={brom.daa}"
        if brom.bypass_succeeded or gpt is not None or dump_list:
            brom_bypassed = True
            part_count = len(gpt.partitions) if gpt else 0
            checks.append(
                SecurityCheckRow(
                    layer=LAYER_BROM,
                    control="SBC / DAA / SLA & BROM Exploit",
                    status="BYPASSED",
                    evidence=(
                        f"Target config {brom.target_config_hex} ({flags}); "
                        f"exploit={brom.exploit_used}, eMMC={brom.emmc_id}, GPT partitions={part_count}"
                    ),
                )
            )
        elif brom.sbc or brom.daa or brom.sla:
            checks.append(
                SecurityCheckRow(
                    layer=LAYER_BROM,
                    control="SBC / DAA / SLA & BROM Exploit",
                    status="ENFORCED",
                    evidence=f"Target config {brom.target_config_hex} ({flags}); BROM access blocked.",
                )
            )
        else:
            checks.append(
                SecurityCheckRow(
                    layer=LAYER_BROM,
                    control="SBC / DAA / SLA & BROM Exploit",
                    status="DISABLED",
                    evidence=f"Target config {brom.target_config_hex} ({flags}); no BROM auth enabled.",
                )
            )
    elif gpt is not None or dump_list:
        brom_bypassed = True
        part_count = len(gpt.partitions) if gpt else 0
        checks.append(
            SecurityCheckRow(
                layer=LAYER_BROM,
                control="SBC / DAA / SLA & BROM Exploit",
                status="BYPASSED",
                evidence=(
                    f"Raw flash artifacts acquired outside OS: GPT partitions={part_count}, "
                    f"binary dumps={len(dump_list)}"
                ),
            )
        )
    else:
        checks.append(
            SecurityCheckRow(
                layer=LAYER_BROM,
                control="SBC / DAA / SLA & BROM Exploit",
                status="NOT_TESTED",
                evidence="No BROM extraction or raw GPT/partition dumps present in case.",
            )
        )

    os_or_boot_enforced = any(
        c.layer in (LAYER_OS, LAYER_BOOT) and c.status == "ENFORCED" for c in checks
    )
    cross_note = ""
    if os_or_boot_enforced and brom_bypassed:
        cross_note = (
            "Cross-Layer Observation: despite active OS and Bootloader security controls "
            "(ENFORCED: Verified Boot / SELinux / FBE), the SoC hardware BootROM (BROM) was "
            "BYPASSED. This grants direct raw read access to the eMMC/UFS flash controller "
            "(GPT layout and unencrypted service partitions such as frp/proinfo), while "
            "userdata remains cryptographically protected by hardware-bound FBE keys (TEE/Keystore) "
            "until user credential unlock."
        )

    return SecurityAssessment(checks=checks, cross_layer_observation=cross_note)
