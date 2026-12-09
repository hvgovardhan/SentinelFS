"""Partition classification and visual category mapping."""

from typing import Tuple


def classify_partition(
    partition_type: str,
    filesystem: str,
    encryption_detected: str,
    has_warnings: bool = False,
) -> Tuple[str, str, str]:
    """Classify a partition into forensic categories and visual color keys.

    Returns:
        Tuple of (classification, visual_category, explanation)
        visual_category is one of: 'normal', 'system', 'encrypted', 'anomaly', 'unknown'
    """
    ptype_upper = partition_type.upper()
    fs_upper = filesystem.upper()

    # Determine semantic classification
    if "EFI SYSTEM" in ptype_upper:
        classification = "EFI System"
    elif "RECOVERY" in ptype_upper:
        classification = "Windows Recovery"
    elif "MICROSOFT BASIC DATA" in ptype_upper or "NTFS" in ptype_upper or "FAT32" in ptype_upper or "FAT16" in ptype_upper:
        classification = "Microsoft Basic Data"
    elif "LUKS" in ptype_upper or "LUKS" in fs_upper:
        classification = "Linux LUKS"
    elif "SWAP" in ptype_upper or "SWAP" in fs_upper:
        classification = "Linux swap"
    elif "LINUX" in ptype_upper or fs_upper in ("EXT2", "EXT3", "EXT4", "XFS", "BTRFS"):
        classification = "Linux filesystem"
    elif any(
        kw in ptype_upper
        for kw in ("RESERVED", "MSR", "LVM", "RAID", "EXTENDED", "PROTECTIVE", "APPLE", "BSD", "DYNAMIC")
    ):
        classification = "Other recognized system partitions"
    elif "UNKNOWN" in ptype_upper:
        classification = "Unknown"
    else:
        classification = "Other recognized system partitions"

    # Determine visual category (investigation classification, not a security verdict)
    if has_warnings:
        visual_category = "anomaly"
        explanation = "Partition exhibits structural warnings or metadata inconsistencies requiring review."
    elif encryption_detected == "Yes":
        visual_category = "encrypted"
        explanation = "Recognizable encryption metadata signature detected in partition header."
    elif classification == "Unknown":
        visual_category = "unknown"
        explanation = "Partition type identifier is not in the recognized MBR/GPT type registry."
    elif classification in ("EFI System", "Windows Recovery", "Linux swap", "Other recognized system partitions"):
        visual_category = "system"
        explanation = f"Classified as a {classification} system/infrastructure partition."
    else:
        visual_category = "normal"
        explanation = f"Recognized {classification} partition with consistent header metadata."

    return classification, visual_category, explanation
