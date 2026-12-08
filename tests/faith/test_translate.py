import json
import os

import pytest

from app.domain.faith.trustguard.translate import TranslationError, translate

HERE = os.path.dirname(__file__)


def _real():
    with open(os.path.join(HERE, "trustguard_latest_assessment_m1.json")) as f:
        return json.load(f)


def test_invalid_entries_are_skipped():
    tg = {"asset": {"type": "MODEL"}, "responses": {
        "tw_property": [
            {"referencedEntity": "SAFE", "property": "impact", "answer": "BOGUS"},
            {"referencedEntity": None, "property": "impact", "answer": "LOW"}],
        "control": [
            {"ontologyUri": "ID001", "property": "implementation", "answer": "MAYBE"},
            {"ontologyUri": None, "property": "implementation", "answer": "YES"}]}}
    assert translate(tg) == []


def test_unknown_asset_type_is_an_error():
    with pytest.raises(TranslationError):
        translate({"asset": {"type": "NO_SUCH_TYPE"}, "responses": {}})


def test_parts_not_applied_to_ssm_yet_are_parsed():
    targets = translate(_real())
    kinds = {}
    for t in targets:
        kinds.setdefault(t["kind"], []).append(t)
    assert len(kinds["threat_likelihood"]) == 15
    assert len(kinds["criticality_answer"]) == 5
    assert kinds["criticality"] == [{"kind": "criticality", "property": "criticalityLevel", "level": "Very High"}]
    assert len(kinds["risk"]) == sum(len(v) for v in _real()["risks"].values())

    assert next(t for t in kinds["threat_likelihood"] if t["property"] == "ID065") == {
        "kind": "threat_likelihood", "property": "ID065",
        "label": "Speculative Decoding Side-Channel Attack", "level": "Negligible"}
    assert next(t for t in kinds["criticality_answer"] if t["property"] == "1")["answer"] == "YES"
    risk = next(t for t in kinds["risk"] if t["property"] == "Model-query Oracle Threat")
    assert (risk["tw_property"], risk["likelihood"], risk["consequence"], risk["risk_value"]) == \
        ("Secure and resilient", "Very High", "Very High", "High")
    assert risk["mitigations"][0] == {"control": "ID020", "status": "NO_ACTION"}


def test_level_ignores_case_and_separators():
    from app.domain.faith.trustguard.mappings import level as _level
    assert {_level(x) for x in ("VERY_HIGH", "Very High", "VeryHigh", "veryhigh")} == {"Very High"}
    assert _level("nonsense") is None and _level(None) is None
