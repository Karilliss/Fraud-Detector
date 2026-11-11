from app.core.enums import ModeratorDecision, ProcessingStatus, Verdict


def test_enums_match_spec():
    assert [s.value for s in ProcessingStatus] == ["PENDING", "ANALYZING", "COMPLETED"]
    assert [v.value for v in Verdict] == ["SAFE", "SUSPICIOUS", "DANGEROUS"]
    assert [d.value for d in ModeratorDecision] == ["APPROVED", "BLOCKED"]
