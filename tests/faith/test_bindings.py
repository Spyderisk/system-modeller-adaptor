from types import SimpleNamespace

import pytest

from app.domain.faith.trustguard import mappings
from app.domain.faith.trustguard.bindings import (AssetTypeMismatchError, apply_changes, check_asset_type, report,
                                                  resolve_targets)

LEVEL_BASE = "http://example.org/domain#ImpactLevel"
TW_BASE = "http://example.org/domain#TrustworthinessLevel"
VIA = {"relation": "hasParameters", "endpoint": "to"}


class FakeSSM:
    """Just enough of the SSM client: per asset the labels of its misbehaviours, TWAs and control sets (with their
    state), the assets related to an asset, and what was sent to the bulk updates"""

    def __init__(self, assets, related):
        self.assets = assets    # asset id -> {"impacts": [labels], "twas": [labels], "controls": {label: proposed}}
        self.related = related  # (asset id, relation, endpoint) -> [asset ids]
        self.impact_payloads, self.twa_payloads, self.control_requests = [], [], []
        self.api_asset = SimpleNamespace(get_asset_twas=self._twas, get_asset_control_sets=self._control_sets)

    def get_asset_misbehaviour_sets(self, model_id, asset_id):
        def ms(label):
            m = SimpleNamespace(misbehaviour_label=label, impact_level=SimpleNamespace(uri=LEVEL_BASE + "Negligible"),
                                impact_level_asserted=False)
            m.to_dict = lambda m=m: {"asset": asset_id, "label": label, "level": m.impact_level.uri.split("#ImpactLevel")[1]}
            return m
        return {label: ms(label) for label in self.assets[asset_id]["impacts"]}

    def _twas(self, model_id, asset_id):
        def twa(label):
            t = SimpleNamespace(attribute=SimpleNamespace(label=label), asserted_tw_level=SimpleNamespace(uri=TW_BASE + "Safe"),
                                tw_level_asserted=False)
            t.to_dict = lambda t=t: {"asset": asset_id, "label": label, "level": t.asserted_tw_level.uri.split("#TrustworthinessLevel")[1]}
            return t
        return {label: twa(label) for label in self.assets[asset_id]["twas"]}

    def _control_sets(self, model_id, asset_id):
        return {label: SimpleNamespace(label=label, uri=f"{asset_id}/{label}", proposed=proposed, work_in_progress=False)
                for label, proposed in self.assets[asset_id]["controls"].items()}

    def get_related_assets(self, model_id, asset_id, relation, endpoint):
        return [{"id": i} for i in self.related.get((asset_id, relation, endpoint), [])]

    def update_impact_bulk(self, model_id, payload):
        self.impact_payloads.append(payload)

    def update_twas_bulk(self, model_id, asset_id, payload):
        self.twa_payloads.append((asset_id, payload))

    def update_controls(self, model_id, request):
        self.control_requests.append((request.proposed, request.controls))


def _raise(*args):
    raise RuntimeError("500 from SSM")


def _asset(impacts=(), twas=(), controls=None):
    return {"impacts": list(impacts), "twas": list(twas), "controls": dict(controls or {})}


def _impact(prop, level, via=None):
    return {"kind": "impact", "property": prop, "value": level, **({"via": via} if via else {})}


def _control(prop, enabled, via=None):
    return {"kind": "control", "property": prop, "value": enabled, **({"via": via} if via else {})}


def _twa(prop, level, via=None):
    return {"kind": "trustworthiness", "property": prop, "value": level, **({"via": via} if via else {})}


def _bind(ssm, targets):
    """Resolve, apply and report the targets on the bound asset "model", as a bind does"""
    changes, unmatched, errors = resolve_targets(ssm, "webkey", "model", targets)
    written, write_errors = apply_changes(ssm, "webkey", changes)
    return report(written, unmatched, errors + write_errors)


# What was sent to SSM, whatever the requests were: (asset, label, level) of impacts and TWAs, (uri, proposed) of controls

def _impacts_sent(ssm):
    return sorted((p["asset"], p["label"], p["level"]) for payload in ssm.impact_payloads for p in payload)


def _twas_sent(ssm):
    return sorted((p["asset"], p["label"], p["level"]) for _, payload in ssm.twa_payloads for p in payload)


def _controls_sent(ssm):
    return sorted((uri, proposed) for proposed, uris in ssm.control_requests for uri in uris)


def test_impact_of_linked_asset_is_applied_to_the_linked_asset():
    ssm = FakeSSM({"model": _asset(impacts=["LossOfRobustness", "LossOfIntegrity"]),
                   "params": _asset(impacts=["LossOfIntegrity", "LossOfConfidentiality"])},
                  {("model", "hasParameters", "to"): ["params"]})
    applied = _bind(ssm, [_impact("LossOfRobustness", "Low"), _impact("LossOfIntegrity", "High", VIA)])

    # the linked asset's LossOfIntegrity is set, not the bound asset's of the same name
    assert _impacts_sent(ssm) == [("model", "LossOfRobustness", "Low"), ("params", "LossOfIntegrity", "High")]
    assert len(applied["impacts"]) == 2
    assert applied["errors"] == [] and applied["unmatched"] == []


def test_control_and_trustworthiness_of_linked_asset_are_applied_to_the_linked_asset():
    ssm = FakeSSM({"model": _asset(twas=["Reliability"], controls={"Logging": False}),
                   "params": _asset(twas=["Reliability"], controls={"Logging": False, "AccessControl": False})},
                  {("model", "hasParameters", "to"): ["params"]})
    applied = _bind(ssm, [
        _twa("Reliability", "Low"), _control("Logging", True),
        _twa("Reliability", "High", VIA), _control("AccessControl", True, VIA)])

    assert _twas_sent(ssm) == [("model", "Reliability", "Low"), ("params", "Reliability", "High")]
    assert _controls_sent(ssm) == [("model/Logging", True), ("params/AccessControl", True)]
    assert len(applied["twas"]) == 2 and len(applied["controls"]) == 2
    assert applied["errors"] == [] and applied["unmatched"] == []


def test_targets_not_matching_the_asset_are_reported_as_unmatched():
    ssm = FakeSSM({"model": _asset(impacts=["LossOfRobustness"]), "params": _asset(impacts=["LossOfIntegrity"])},
                  {("model", "hasParameters", "to"): ["params"]})
    applied = _bind(ssm, [
        _impact("LossOfSafety", "Low"), _impact("LossOfIntegrity", "High"),  # not on the bound asset (only on the linked one)
        _impact("LossOfNothing", "High", VIA)])
    assert sorted(applied["unmatched"]) == ["LossOfIntegrity", "LossOfNothing", "LossOfSafety"]
    assert _impacts_sent(ssm) == []


@pytest.mark.parametrize("related", [[], ["params1", "params2"]])
def test_targets_of_linked_asset_are_skipped_if_the_linked_asset_is_not_unique_or_missing(related):
    ssm = FakeSSM({"model": _asset(impacts=["LossOfRobustness", "LossOfIntegrity"], controls={"Logging": False}),
                   "params1": _asset(impacts=["LossOfIntegrity"], controls={"Logging": False}),
                   "params2": _asset(impacts=["LossOfIntegrity"], controls={"Logging": False})},
                  {("model", "hasParameters", "to"): related})
    applied = _bind(ssm, [
        _impact("LossOfRobustness", "Low"), _impact("LossOfIntegrity", "High", VIA), _control("Logging", True, VIA)])

    # the bound asset's impacts are still applied; nothing else is, and it is not reported as an error
    assert _impacts_sent(ssm) == [("model", "LossOfRobustness", "Low")]
    assert _controls_sent(ssm) == []
    assert applied["errors"] == []


def test_failure_to_find_the_linked_asset_is_reported_and_does_not_stop_the_bound_asset():
    ssm = FakeSSM({"model": _asset(impacts=["LossOfRobustness"])}, {})
    ssm.get_related_assets = _raise
    applied = _bind(ssm, [_impact("LossOfRobustness", "Low"), _impact("LossOfIntegrity", "High", VIA)])

    assert _impacts_sent(ssm) == [("model", "LossOfRobustness", "Low")]
    assert len(applied["errors"]) == 1


def test_the_asset_must_have_the_type_the_trustguard_asset_maps_to(monkeypatch):
    monkeypatch.setitem(mappings.ASSET_TYPES, "TG_TYPE", "SsmType")
    ssm = SimpleNamespace(get_asset_type=lambda model, asset: "http://example.org/domain#SsmType")
    check_asset_type(ssm, "webkey", "model", "TG_TYPE")   # does not raise

    ssm = SimpleNamespace(get_asset_type=lambda model, asset: "http://example.org/domain#OtherType")
    with pytest.raises(AssetTypeMismatchError):
        check_asset_type(ssm, "webkey", "model", "TG_TYPE")


def test_changes_are_reported_only_if_they_were_written():
    ssm = FakeSSM({"model": _asset(impacts=["LossOfRobustness"], controls={"Logging": False})}, {})
    ssm.update_impact_bulk = _raise
    applied = _bind(ssm, [_impact("LossOfRobustness", "Low"), _control("Logging", True)])

    assert applied["impacts"] == [] and len(applied["errors"]) == 1
    assert len(applied["controls"]) == 1
