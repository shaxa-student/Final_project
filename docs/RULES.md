# Android rule packs

Quark Engine 26.10.1 uses 280 rules pinned to commit `80c902f420cf0b7d70ef9e41a9095e445171d01e`. `scripts/install_android_tools.py` verifies the archive, and each scan records a digest of actual rule bytes. `QUARK_RULES` selects the directory. Compose mounts it read-only. Upstream partial matches and aggregate labels do not directly score; `services/analysis/android_behavior.py` documents the scored combinations.

YARA-X scans the APK and bounded decompressed members, keeping member-relative offsets. The shipped rules include an inert fixture marker and two unmodified historical Android rules (SlemBunk and HackingTeam implant). GPL-2.0 author/license/source headers and digest manifest are retained under `rules/yara/community`. These are supplemental historical signatures, not a current comprehensive feed. Repeated copies of one rule do not inflate the score.

`YARA_RULES_ROOT` can point to an operator-maintained licensed pack. Includes and symlinks are rejected; sources and output are bounded. Invalid rules fail visibly. Rebuild Compose after changing bundled rules; reanalyze samples to apply changes.
