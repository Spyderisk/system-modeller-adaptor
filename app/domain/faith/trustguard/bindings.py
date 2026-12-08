##///////////////////////////////////////////////////////////////////////
##
## © University of Southampton
## Digital Health and Biomedical Engineering (DHBE),
## IT Innovation Centre, 2025
##
## Copyright in this software belongs to University of Southampton,
## Digital Health and Biomedical Engineering (DHBE), IT Innovation Centre,
## Highfield Campus, SO17 1BJ, UK.
##
## This software may not be used, sold, licensed, transferred, copied,
## or reproduced in whole or in part in any manner or form or on any media
## by any person other than in accordance with the terms of the Licence
## Agreement supplied with the software, or otherwise without the prior
## written consent of the copyright owners.
##
## This software is distributed WITHOUT ANY WARRANTY, without even the
## implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE,
## except where stated in the Licence Agreement supplied with the software.
##
##      Created By :            Panos Melas
##      Created Date :          2026-11-23
##      Created for Project :   FAITH
##
##///////////////////////////////////////////////////////////////////////

##///////////////////////////////////////////////////////////////////////
##
## TrustGuard external-binding endpoints
##
## Provides the adaptor side of the generic "external asset binding" feature:
##   POST   /v2/trustguard/models/{model_webkey}/bind        -> fetch+translate+apply
##
## On bind: call the TrustGuard client -> translate -> apply impacts/TWAs via
## ssmclientlib. The binding metadata is recorded by the SSM widget, not here:
## the adaptor is metadata-agnostic and only applies levels.
##
##///////////////////////////////////////////////////////////////////////

import logging
from typing import Optional

import requests
from ssmclientlib.models.update_controls_request import UpdateControlsRequest

from app.domain.ssm_wrapper import SSMClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# TEMPORARY: ssmclient extended with bulk-endpoint methods.
# Remove this whole block and revert make_ssm_client to a plain SSMClient() once
# ssmclientlib is regenerated, then call the generated ssm.api_asset.<stub> instead.
# ---------------------------------------------------------------------------
class _SSMClientWithBulk(SSMClient):
    """SSMClient extended with the new bulk TWAS/impact endpoints and the per-asset misbehaviours and type reads"""

    def __init__(self, *args, cookie=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._fwd_cookie = cookie

    def _bulk_headers(self):
        return {"Cookie": self._fwd_cookie} if self._fwd_cookie else {}

    def get_asset_misbehaviour_sets(self, model_id, asset_id):
        """GET /models/{modelId}/assets/{assetId}/misbehaviours -> {uri: MisbehaviourSet}, the misbehaviour sets of one asset
        (without their causes and effects), instead of getting the whole asset"""
        api_client = self.api_asset.api_client
        param = api_client.param_serialize(
            method='GET',
            resource_path='/models/{modelId}/assets/{assetId}/misbehaviours',
            path_params={'modelId': model_id, 'assetId': asset_id},
            header_params={'Accept': api_client.select_header_accept(['*/*'])},
            auth_settings=[])
        response_data = api_client.call_api(*param)
        response_data.read()
        return api_client.response_deserialize(
            response_data=response_data,
            response_types_map={'200': "Dict[str, MisbehaviourSet]"}).data

    def get_asset_type(self, model_id, asset_id):
        """GET /models/{modelId}/assets/{assetId}/type -> the URI of the type of one asset,
        instead of getting the whole asset"""
        api_client = self.api_asset.api_client
        param = api_client.param_serialize(
            method='GET',
            resource_path='/models/{modelId}/assets/{assetId}/type',
            path_params={'modelId': model_id, 'assetId': asset_id},
            header_params={'Accept': api_client.select_header_accept(['*/*'])},
            auth_settings=[])
        response_data = api_client.call_api(*param)
        response_data.read()
        return api_client.response_deserialize(
            response_data=response_data,
            response_types_map={'200': "Asset"}).data.type

    def update_twas_bulk(self, model_id, asset_id, twas_payload):
        r = requests.put(
            f"{self.ssm_host}/models/{model_id}/assets/{asset_id}/twas/bulk",
            json=twas_payload, headers=self._bulk_headers(), timeout=30)
        r.raise_for_status()
        return r

    def update_impact_bulk(self, model_id, ms_payload):
        r = requests.put(
            f"{self.ssm_host}/models/{model_id}/misbehaviours/impact/bulk",
            json=ms_payload, headers=self._bulk_headers(), timeout=30)
        r.raise_for_status()
        return r
# --------------------------- end TEMPORARY block ---------------------------


def make_ssm_client(cookie: Optional[str]) -> SSMClient:
    """Build a fresh SSMClient whose calls carry the user's forwarded SSM session cookie"""
    ssm = _SSMClientWithBulk(cookie=cookie)
    if cookie:
        # All api_* share one ApiClient, so this header applies to every call.
        ssm.api_asset.api_client.set_default_header("Cookie", cookie)
    return ssm


# TODO: don't rely on URI structure, query ssm the URIs for the levels.
def _set_level_uri(level_obj, level_label):
    """Rewrite a Level object's uri to point at <base>#<TypePrefix><LevelLabel>,
    keeping the same level type prefix (TrustworthinessLevel / ImpactLevel) and
    base namespace already present on the object. Returns the new uri or None."""
    if level_obj is None or not getattr(level_obj, "uri", None):
        return None
    old_uri = level_obj.uri
    base, _, frag = old_uri.partition("#")
    # frag looks like "TrustworthinessLevelMedium" or "ImpactLevelHigh";
    # strip the trailing level label to recover the type prefix.
    for prefix in ("TrustworthinessLevel", "ImpactLevel"):
        if frag.startswith(prefix):
            # SSM level URIs end with the label without spaces: 'Very High' -> 'VeryHigh'.
            new_uri = f"{base}#{prefix}{level_label.replace(' ', '')}"
            level_obj.uri = new_uri
            return new_uri
    return None


class AssetTypeMismatchError(Exception):
    """The SSM asset is not of the type the TrustGuard asset maps to (reported to the user)"""


def check_asset_type(ssm: SSMClient, model_webkey: str, asset_id: str, tg_asset_type: str, targets: list):
    """Raise AssetTypeMismatchError unless the SSM asset has the type the impact targets were mapped to"""
    expected = {t["ssm_asset_type"] for t in targets if t["kind"] == "impact"}
    if not expected:
        return
    actual = (ssm.get_asset_type(model_webkey, asset_id) or "").split("#")[-1]
    if actual not in expected:
        raise AssetTypeMismatchError(
            f"A TrustGuard asset of type {tg_asset_type} maps to an SSM asset of type {' or '.join(sorted(expected))}, "
            f"but the selected asset has type {actual}.")


def apply_targets(ssm: SSMClient, model_webkey: str, asset_id: str, targets: list) -> dict:
    """Apply translated targets to the SSM asset: trustworthiness and impact
    {kind, property, level} targets, and control {kind, property, enabled} targets.

    Returns an "applied" report: {"twas", "impacts", "controls", "unmatched", "errors"}.
    Per-step SSM failures are collected in "errors" rather than raised, so a
    partial apply is still reported back to the caller.
    """
    tw_targets = {t["property"].lower(): t["level"] for t in targets if t["kind"] == "trustworthiness"}
    imp_targets = {t["property"].lower(): t["level"] for t in targets if t["kind"] == "impact"}
    ctl_targets = {t["property"].lower(): t["enabled"] for t in targets if t["kind"] == "control"}

    applied = {"twas": [], "impacts": [], "controls": [], "unmatched": [], "errors": []}

    # 1. Collect the changes

    # 1a. Match trustworthiness targets to the asset's TWAs (by attribute label)
    twa_payload = []
    if tw_targets:
        try:
            twas = ssm.api_asset.get_asset_twas(model_webkey, asset_id)
            for twa in (twas or {}).values():
                attr_label = (getattr(twa.attribute, "label", None) or "").lower()
                level = tw_targets.get(attr_label)
                if not level or _set_level_uri(twa.asserted_tw_level, level) is None:
                    continue
                twa.tw_level_asserted = True
                twa_payload.append(twa.to_dict())
                applied["twas"].append({"twa": twa.attribute.label, "level": level})
        except Exception as e:
            applied["errors"].append(f"get_asset_twas: {e}")

    # 1b. Match impact targets to the asset's misbehaviours (by label)
    ms_payload = []
    if imp_targets:
        try:
            misbehaviour_sets = ssm.get_asset_misbehaviour_sets(model_webkey, asset_id)
            for ms in (misbehaviour_sets or {}).values():
                ms_label = (getattr(ms, "misbehaviour_label", None) or getattr(ms, "label", None) or "")
                level = imp_targets.get(ms_label.lower())
                if not level or _set_level_uri(ms.impact_level, level) is None:
                    continue
                ms.impact_level_asserted = True
                ms_payload.append(ms.to_dict())
                applied["impacts"].append({"misbehaviour": ms_label, "level": level})
        except Exception as e:
            applied["errors"].append(f"get_asset misbehaviours: {e}")

    # 1c. Match control targets to the asset's control sets (by control label).
    # Only controls whose value changes are collected, grouped by (proposed, workInProgress).
    ctl_groups = {}   # (proposed, work_in_progress) -> [control set uris]
    if ctl_targets:
        try:
            control_sets = ssm.api_asset.get_asset_control_sets(model_webkey, asset_id)
            for cs in (control_sets or {}).values():
                enabled = ctl_targets.get((cs.label or "").lower())
                if enabled is None:
                    continue
                if bool(cs.proposed) != enabled:
                    # A control cannot be work-in-progress without being proposed.
                    wip = bool(cs.work_in_progress) if enabled else False
                    ctl_groups.setdefault((enabled, wip), []).append(cs.uri)
                applied["controls"].append({"control": cs.label, "enabled": enabled})
        except Exception as e:
            applied["errors"].append(f"get_asset_control_sets: {e}")

    # 1d. TrustGuard data that is parsed by translate() but not applicable to SSM    
    linked_asset_impact_targets = [t for t in targets if t["kind"] == "impact_linked_asset"]
    criticality_targets = [t for t in targets if t["kind"] in ("criticality", "criticality_answer")]
    threat_likelihood_targets = [t for t in targets if t["kind"] == "threat_likelihood"]
    risk_targets = [t for t in targets if t["kind"] == "risk"]

    # 2. Apply the changes to SSM in bulk, recording any errors.

    # 2a. Apply TWAs (one bulk request)
    if twa_payload:
        try:
            ssm.update_twas_bulk(model_webkey, asset_id, twa_payload)
        except Exception as e:
            applied["errors"].append(f"twas/bulk: {e}")

    # 2b. Apply impact levels (one bulk request)
    if ms_payload:
        try:
            ssm.update_impact_bulk(model_webkey, ms_payload)
        except Exception as e:
            applied["errors"].append(f"impact/bulk: {e}")

    # 2c. Apply controls: one bulk request per (proposed, workInProgress) group
    for (proposed, wip), uris in ctl_groups.items():
        try:
            ssm.update_controls(model_webkey, UpdateControlsRequest(
                controls=uris, proposed=proposed, work_in_progress=wip))
        except Exception as e:
            applied["errors"].append(f"controls (proposed={proposed}): {e}")

    # 2d. TrustGuard data that is d NOT applicable to SSM
    if linked_asset_impact_targets:
        # TODO: find the linked "Model parameter" asset and apply these impacts to it.
        logger.debug("not applying %d impacts of linked assets: %s", len(linked_asset_impact_targets),
                     sorted({t["ssm_asset_type"] for t in linked_asset_impact_targets}))

    if criticality_targets:        
        logger.debug("not applying %d criticality values: no such concept in SSM", len(criticality_targets))

    if threat_likelihood_targets:        
        logger.debug("not applying %d threat likelihoods: computed by SSM", len(threat_likelihood_targets))

    if risk_targets:        
        logger.debug("not applying %d risks: computed by SSM", len(risk_targets))

    # Record any target properties that didn't match a property on this asset.
    matched = {a["twa"].lower() for a in applied["twas"]} | \
              {a["misbehaviour"].lower() for a in applied["impacts"]} | \
              {a["control"].lower() for a in applied["controls"]}
    applied["unmatched"] = [t["property"] for t in targets
                            if t["kind"] in ("trustworthiness", "impact", "control") and t["property"].lower() not in matched]

    return applied
