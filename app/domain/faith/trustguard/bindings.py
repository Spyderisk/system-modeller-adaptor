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
## On bind (see faith_service.bind_trustguard_asset):
##   1. TrustGuard client: get the latest assessment json of the TrustGuard asset
##   2. translate.translate(): TrustGuard json -> targets in SSM terms (static, mappings.py)
##   3. check_asset_type(), resolve_targets(): find the targets in the SSM model (reads SSM)
##   4. apply_changes(): write the changes to SSM in bulk
##   5. report(): report what was written
## The binding metadata is recorded by the SSM widget, not here:
## the adaptor is metadata-agnostic and only applies levels.
##
##///////////////////////////////////////////////////////////////////////

import logging
from typing import NamedTuple, Optional

import requests
from ssmclientlib.models.update_controls_request import UpdateControlsRequest

from app.domain.faith.trustguard import mappings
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

    def get_related_assets(self, model_id, asset_id, relation, endpoint):
        """GET /models/{modelId}/assets/{assetId}/related -> list of {"uri", "id", "label"} of the assets linked to the
        asset by the relation (domain relation name, e.g. "hasParameters"); endpoint "to" if they are the targets
        of the relation, "from" if they are the sources. May be empty or have several assets."""
        r = requests.get(
            f"{self.ssm_host}/models/{model_id}/assets/{asset_id}/related",
            params={"relation": relation, "endpoint": endpoint}, headers=self._bulk_headers(), timeout=30)
        r.raise_for_status()
        return r.json()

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
    base namespace already present on the object.
    Raises ValueError if the object has no uri of that form to base the new one on."""
    if level_obj is None or not level_obj.uri:
        raise ValueError(f"cannot set level {level_label}: the item has no level to base its URI on")
    base, _, frag = level_obj.uri.partition("#")
    # frag looks like "TrustworthinessLevelMedium" or "ImpactLevelHigh";
    # strip the trailing level label to recover the type prefix.
    for prefix in ("TrustworthinessLevel", "ImpactLevel"):
        if frag.startswith(prefix):
            # SSM level URIs end with the label without spaces: 'Very High' -> 'VeryHigh'.
            level_obj.uri = f"{base}#{prefix}{level_label.replace(' ', '')}"
            return
    raise ValueError(f"cannot set level {level_label}: unexpected level URI {level_obj.uri}")


class AssetTypeMismatchError(Exception):
    """The SSM asset is not of the type the TrustGuard asset maps to (reported to the user)"""


def check_asset_type(ssm: SSMClient, model_webkey: str, asset_id: str, tg_asset_type: str):
    """Raise AssetTypeMismatchError unless the SSM asset has the type the TrustGuard asset type maps to"""
    expected = mappings.ASSET_TYPES[tg_asset_type]
    actual = (ssm.get_asset_type(model_webkey, asset_id) or "").split("#")[-1]
    if actual != expected:
        raise AssetTypeMismatchError(
            f"A TrustGuard asset of type {tg_asset_type} maps to an SSM asset of type {expected}, "
            f"but the selected asset has type {actual}.")


# --- Updaters, one per kind of SSM item: find the items in an asset, build their payloads, send them in bulk ---

class _Updater:
    report_key = None  # key of the changes of this kind in the status report

    def read(self, ssm, model_webkey, asset_id):
        """For a given asset, return all items of this kind (consequence, TWA or control) in the asset: {uri: item}"""
        raise NotImplementedError

    def label(self, item):
        """For a given item of this kind, return its label (to match with the target's property)"""
        raise NotImplementedError

    def build_payload(self, asset_id, item, value):
        """For a given item of this kind and its new value, build the payload to send and its batch (the bulk request
        it goes in): (batch, payload)"""
        raise NotImplementedError

    def send(self, ssm, model_webkey, batch, payloads):
        """Send one bulk request for a batch of changes of this kind"""
        raise NotImplementedError


class _TwaUpdater(_Updater):
    """TWAs get their new level; one bulk request per asset, with the TWAs"""
    report_key = "twas"

    def read(self, ssm, model_webkey, asset_id):
        return ssm.api_asset.get_asset_twas(model_webkey, asset_id)

    def label(self, item):
        return item.attribute.label

    def build_payload(self, asset_id, item, value):
        _set_level_uri(item.asserted_tw_level, value)
        item.tw_level_asserted = True
        return asset_id, item.to_dict()

    def send(self, ssm, model_webkey, batch, payloads):
        ssm.update_twas_bulk(model_webkey, batch, payloads)


class _ImpactUpdater(_Updater):
    """Misbehaviour sets get their new impact level; one bulk request for all the assets, with the misbehaviour sets"""
    report_key = "impacts"

    def read(self, ssm, model_webkey, asset_id):
        return ssm.get_asset_misbehaviour_sets(model_webkey, asset_id)

    def label(self, item):
        return item.misbehaviour_label

    def build_payload(self, asset_id, item, value):
        _set_level_uri(item.impact_level, value)
        item.impact_level_asserted = True
        return None, item.to_dict()

    def send(self, ssm, model_webkey, batch, payloads):
        ssm.update_impact_bulk(model_webkey, payloads)


class _ControlUpdater(_Updater):
    """Control sets get proposed or not; one bulk request per (proposed, workInProgress), with the control set uris"""
    report_key = "controls"

    def read(self, ssm, model_webkey, asset_id):
        return ssm.api_asset.get_asset_control_sets(model_webkey, asset_id)

    def label(self, item):
        return item.label

    def build_payload(self, asset_id, item, value):
        # SSM rejects a control that is work-in-progress without being proposed.
        return (value, bool(item.work_in_progress) if value else False), item.uri

    def send(self, ssm, model_webkey, batch, payloads):
        proposed, wip = batch
        ssm.update_controls(model_webkey, UpdateControlsRequest(controls=payloads, proposed=proposed, work_in_progress=wip))


_UPDATERS = {"trustworthiness": _TwaUpdater(), "impact": _ImpactUpdater(), "control": _ControlUpdater()}


# --- 3. Resolve the targets in the SSM model: their asset, their SSM item and its new state (reads SSM only) ---

class Change(NamedTuple):
    """A resolved target: the change of one SSM item"""
    kind: str        # "trustworthiness", "impact" or "control"
    asset: str       # id of the SSM asset of the item
    property: str    # label of the item
    value: object    # the new level label, or enabled (bool) for a control
    batch: object    # the bulk request the change goes in (see _Updater.build_payload)
    payload: object  # what the bulk request needs of the item


def _find_linked_asset(ssm: SSMClient, model_webkey: str, asset_id: str, via: dict, errors: list) -> Optional[str]:
    """The id of the one SSM asset linked to the asset by `via` or None (if there is not exactly one, it is only
    logged, like any other target that cannot be mapped; if the lookup fails, it is added to the errors)"""
    try:
        related = ssm.get_related_assets(model_webkey, asset_id, via["relation"], via["endpoint"])
    except Exception as e:
        errors.append(f"linked asset ({via['relation']}): {e}")
        return None
    if len(related) != 1:
        logger.warning("[trustguard.bind] not applying the targets of the asset linked to asset %s by %s (%s end): "
                       "%d assets found, expected 1", asset_id, via["relation"], via["endpoint"], len(related))
        return None
    return related[0]["id"]


def _changes_of(ssm: SSMClient, model_webkey: str, asset_id: str, kind: str, targets: list) -> tuple:
    """Find the SSM items of the asset for targets of one kind, by label: (changes, properties not found)"""
    updater = _UPDATERS[kind]
    wanted = {t["property"].lower(): t for t in targets}
    changes, matched = [], set()
    for item in (updater.read(ssm, model_webkey, asset_id) or {}).values():
        label = updater.label(item) or ""
        target = wanted.get(label.lower())
        if target:
            matched.add(label.lower())
            batch, payload = updater.build_payload(asset_id, item, target["value"])
            changes.append(Change(kind, asset_id, label, target["value"], batch, payload))
    return changes, [t["property"] for key, t in wanted.items() if key not in matched]


def resolve_targets(ssm: SSMClient, model_webkey: str, asset_id: str, targets: list) -> tuple:
    """Resolve the targets {kind, property, value, via?} in the SSM model: (changes, properties not found, errors).

    A target applies to the bound asset or, if it has "via", to the one asset linked to it like that (looked up once
    per via; the targets are left out if there is not exactly one). Its SSM item is found in the asset by label."""
    errors = []
    linked = {}         # (relation, endpoint) -> asset id or None
    by_asset_kind = {}  # (asset id, kind) -> targets
    for t in targets:
        target_asset = asset_id
        if t.get("via"):
            via = (t["via"]["relation"], t["via"]["endpoint"])
            if via not in linked:
                linked[via] = _find_linked_asset(ssm, model_webkey, asset_id, t["via"], errors)
            target_asset = linked[via]
        if target_asset:
            by_asset_kind.setdefault((target_asset, t["kind"]), []).append(t)

    changes, unmatched = [], []
    for (target_asset, kind), kind_targets in by_asset_kind.items():
        try:
            asset_changes, not_found = _changes_of(ssm, model_webkey, target_asset, kind, kind_targets)
        except Exception as e:
            errors.append(f"{kind} of asset {target_asset}: {e}")
            continue
        changes += asset_changes
        unmatched += not_found
    return changes, unmatched, errors


# --- 4. Apply the changes to SSM (writes SSM only), and 5. report what was written ---

def apply_changes(ssm: SSMClient, model_webkey: str, changes: list) -> tuple:
    """Send the changes to SSM in bulk requests: (the changes written, errors)"""
    batches = {}  # (kind, batch) -> changes
    for c in changes:
        batches.setdefault((c.kind, c.batch), []).append(c)
    written, errors = [], []
    for (kind, batch), batch_changes in batches.items():
        try:
            _UPDATERS[kind].send(ssm, model_webkey, batch, [c.payload for c in batch_changes])
        except Exception as e:
            errors.append(f"{kind} update: {e}")
            continue
        written += batch_changes
    return written, errors


def report(written: list, unmatched: list, errors: list) -> dict:
    """The status for the UI: the changes written as {"property", "value", "asset"} by kind ("twas", "impacts",
    "controls"; the UI shows their number), the properties not found in the model ("unmatched") and the errors ("errors")"""
    status = {u.report_key: [] for u in _UPDATERS.values()}
    for c in written:
        status[_UPDATERS[c.kind].report_key].append({"property": c.property, "value": c.value, "asset": c.asset})
    return {**status, "unmatched": unmatched, "errors": errors}
