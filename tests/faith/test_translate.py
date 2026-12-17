import json
import os

import pytest

from app.domain.faith.trustguard import mappings
from app.domain.faith.trustguard.translate import TranslationError, translate

HERE = os.path.dirname(__file__)
VIA = mappings.Via("someRelation", "to")


def _real():
    with open(os.path.join(HERE, "trustguard_latest_assessment_m1.json")) as f:
        return json.load(f)


@pytest.fixture
def tg_type(monkeypatch):
    """A TrustGuard asset type with a small test mapping, so that the tests do not depend on the real mapping"""
    monkeypatch.setitem(mappings.ASSET_TYPES, "TG_TYPE", "SsmType")
    monkeypatch.setitem(mappings.CONSEQUENCES, "TG_TYPE", {"P1": [mappings.Mapped("Consequence1")],
                                                          "P2": [mappings.Mapped("Consequence2", VIA)]})
    monkeypatch.setitem(mappings.CONTROLS, "C1", mappings.Mapped("Control1"))
    monkeypatch.setitem(mappings.CONTROLS, "C2", mappings.Mapped("Control2", VIA))
    return "TG_TYPE"


def test_mapped_items_become_targets_with_their_via(tg_type):
    tg = {"asset": {"type": tg_type}, "responses": {
        "tw_property": [{"referencedEntity": "P1", "property": "impact", "answer": "HIGH"},
                        {"referencedEntity": "P2", "property": "impact", "answer": "LOW"},
                        {"referencedEntity": "UNMAPPED", "property": "impact", "answer": "LOW"}],
        "control": [{"ontologyUri": "C1", "property": "implementation", "answer": "YES"},
                    {"ontologyUri": "C2", "property": "implementation", "answer": "NO"},
                    {"ontologyUri": "UNMAPPED", "property": "implementation", "answer": "YES"}]}}
    by_property = {t["property"]: t for t in translate(tg)}

    assert {p: t["value"] for p, t in by_property.items()} == {
        "Consequence1": mappings.level("HIGH"), "Consequence2": mappings.level("LOW"), "Control1": True, "Control2": False}
    assert "via" not in by_property["Consequence1"] and "via" not in by_property["Control1"]
    assert by_property["Consequence2"]["via"] == by_property["Control2"]["via"] == {"relation": "someRelation", "endpoint": "to"}


def test_invalid_entries_are_skipped(tg_type):
    tg = {"asset": {"type": tg_type}, "responses": {
        "tw_property": [
            {"referencedEntity": "P1", "property": "impact", "answer": "BOGUS"},
            {"referencedEntity": None, "property": "impact", "answer": "LOW"}],
        "control": [
            {"ontologyUri": "C1", "property": "implementation", "answer": "MAYBE"},
            {"ontologyUri": None, "property": "implementation", "answer": "YES"}]}}
    assert translate(tg) == []


def test_unknown_asset_type_is_an_error():
    with pytest.raises(TranslationError):
        translate({"asset": {"type": "NO_SUCH_TYPE"}, "responses": {}})


def test_a_real_assessment_translates_into_targets():
    targets = translate(_real())
    assert targets and all({"kind", "property", "value"} <= t.keys() for t in targets)


def test_level_ignores_case_and_separators():
    variants = {mappings.level(x) for x in ("VERY_HIGH", "Very High", "VeryHigh", "veryhigh")}
    assert len(variants) == 1 and None not in variants
    assert mappings.level("nonsense") is None and mappings.level(None) is None
