"""Process-level transfer and expansion safety limits."""
from __future__ import annotations

import os


def positive_env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


def nonnegative_env_int(name: str, default: int) -> int:
    """Like ``positive_env_int`` but 0 is a real setting, not a request for the default."""
    try:
        value = int(os.environ.get(name, str(default)))
        return value if value >= 0 else default
    except (TypeError, ValueError):
        return default


MAX_METADATA_DOWNLOAD_BYTES = positive_env_int(
    "FEATHERED_MAX_METADATA_DOWNLOAD_BYTES", 256 * 1024 * 1024
)
MAX_METADATA_EXPANDED_BYTES = positive_env_int(
    "FEATHERED_MAX_METADATA_EXPANDED_BYTES", 768 * 1024 * 1024
)
MAX_PACKAGE_DOWNLOAD_BYTES = positive_env_int(
    "FEATHERED_MAX_PACKAGE_DOWNLOAD_BYTES", 32 * 1024 * 1024 * 1024
)

# Expanded-byte ceilings alone do not bound parser/process memory.  These
# aggregate limits cap the number of Python objects and retained text a hostile
# repository can induce after decompression while remaining well above normal
# distribution repository sizes.
MAX_METADATA_PACKAGE_RECORDS = positive_env_int(
    "FEATHERED_MAX_METADATA_PACKAGE_RECORDS", 250_000
)
MAX_METADATA_RELATIONSHIP_RECORDS = positive_env_int(
    "FEATHERED_MAX_METADATA_RELATIONSHIP_RECORDS", 4_000_000
)
# RPM primary.xml carries many more explicit provides/requires records than
# comparable APT indexes, because every kernel build repeats the kernel's symbol
# list. In December 2026 AlmaLinux 8 BaseOS listed 6.5m entries and was growing
# by 4m a year, but only 87,405 of them were distinct. The RPM parser keeps one
# object per distinct entry, so MAX_METADATA_RELATIONSHIP_RECORDS bounds those
# and this larger ceiling bounds the repeated references to them.
# An operator's explicit legacy cross-format override must continue to
# constrain RPM unless they also choose the RPM-specific override.
MAX_RPM_METADATA_RELATIONSHIP_RECORDS = positive_env_int(
    "FEATHERED_MAX_RPM_METADATA_RELATIONSHIP_RECORDS",
    MAX_METADATA_RELATIONSHIP_RECORDS
    if "FEATHERED_MAX_METADATA_RELATIONSHIP_RECORDS" in os.environ else 24_000_000,
)
# The same repetition makes RPM primary.xml large once unpacked (562 MB for
# AlmaLinux 8 BaseOS). It is unpacked to a temporary file and parsed as a stream,
# so this bounds disk space rather than memory.
MAX_RPM_METADATA_EXPANDED_BYTES = positive_env_int(
    "FEATHERED_MAX_RPM_METADATA_EXPANDED_BYTES",
    MAX_METADATA_EXPANDED_BYTES
    if "FEATHERED_MAX_METADATA_EXPANDED_BYTES" in os.environ else 2 * 1024 * 1024 * 1024,
)
MAX_METADATA_FILE_ENTRIES = positive_env_int(
    "FEATHERED_MAX_METADATA_FILE_ENTRIES", 4_000_000
)
MAX_RETAINED_METADATA_CHARS = positive_env_int(
    "FEATHERED_MAX_RETAINED_METADATA_CHARS", 128 * 1024 * 1024
)

# The payload cache is an optimisation beside the output folder, so it is bounded
# rather than left to grow with every refresh. After each build it is trimmed to
# this many bytes, least recently used first. Entries that build used are never
# evicted, even when they alone exceed the limit. 0 bytes disables the cache.
PAYLOAD_CACHE_MAX_BYTES = nonnegative_env_int(
    "FEATHERED_PAYLOAD_CACHE_BYTES", 2 * 1024 * 1024 * 1024
)
# Days since an entry was last used before it expires. 0 means no age limit; the
# size limit still applies.
PAYLOAD_CACHE_MAX_AGE_DAYS = nonnegative_env_int("FEATHERED_PAYLOAD_CACHE_DAYS", 30)

__all__ = [
    "MAX_METADATA_DOWNLOAD_BYTES",
    "MAX_METADATA_EXPANDED_BYTES",
    "MAX_METADATA_FILE_ENTRIES",
    "MAX_METADATA_PACKAGE_RECORDS",
    "MAX_METADATA_RELATIONSHIP_RECORDS",
    "MAX_RPM_METADATA_EXPANDED_BYTES",
    "MAX_RPM_METADATA_RELATIONSHIP_RECORDS",
    "MAX_PACKAGE_DOWNLOAD_BYTES",
    "MAX_RETAINED_METADATA_CHARS",
    "PAYLOAD_CACHE_MAX_AGE_DAYS",
    "PAYLOAD_CACHE_MAX_BYTES",
    "nonnegative_env_int",
    "positive_env_int",
]
