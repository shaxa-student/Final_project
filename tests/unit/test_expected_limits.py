from services.worker.tasks import split_notes


def test_expected_limits_are_notes_not_coverage_gaps():
    gaps, notes = split_notes(
        [
            "Embedded native strings inspected; native code is not decompiled: 4",
            "Highly compressible padding entries were skipped (over 100:1) (259 entries)",
            "Offline Android reputation catalog is unavailable or stale; a missing match cannot clear the APK",
        ]
    )
    assert gaps == [
        "Offline Android reputation catalog is unavailable or stale; a missing match cannot clear the APK"
    ]
    assert len(notes) == 2
