// SPDX-License-Identifier: MIT
rule Aegis_Benign_Fixture : fixture {
    meta:
        description = "Self-authored benign test marker; not malware detection"
        author = "DroidLens"
    strings:
        $marker = "AEGIS_BENIGN_FIXTURE" ascii wide
    condition:
        $marker
}
