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
## TrustGuard -> Spyderisk translation
##
## Parses TrustGuard's latest-assessment json (AssessmentStatusDto, from
## GET /assessment/latest/details/{assetHubId}) into SSM targets.
##
## The translation is based on the mapping tables in mappings.py.
##
##///////////////////////////////////////////////////////////////////////

import logging

from app.domain.faith.trustguard import mappings

logger = logging.getLogger(__name__)


def _linked(target: dict, via) -> dict:
    """Mark the target as belonging to the SSM asset linked to the bound one by `via` (nothing if it is the bound asset's)"""
    if via:
        target["via"] = {"relation": via.relation, "endpoint": via.endpoint}
    return target


class TranslationError(Exception):
    """The TrustGuard assessment cannot be translated to SSM (reported to the user)"""


def _yes_no(answer):
    a = str(answer).strip().upper() if answer is not None else ""
    return True if a == "YES" else False if a == "NO" else None


def translate(tg_json: dict) -> list:
    """Turn a TrustGuard assessment (AssessmentStatusDto) into the SSM targets to apply.

    Every target has the same form: {"kind": <"impact"|"control">, "property": <SSM name>, "value": <see below>,
    "via": <optional>, ...information about where it came from}:
      - responses.tw_property (property "impact"): impact of losing the named trustworthiness characteristic,
        mapped to the SSM consequence with mappings.CONSEQUENCES, by the property and the TrustGuard asset type
        -> kind "impact", property <SSM consequence, e.g. LossOfConfidentiality>, value <impact level label>;
        also "tg_property" (the TrustGuard property)
      - responses.control (property "implementation", answer YES/NO)
        -> kind "control", property <SSM control, with mappings.CONTROLS>, value <enabled: bool>;
        also "tg_control" (the TrustGuard control, its ontologyUri)

    A target that belongs to another SSM asset than the bound one (see mappings.Via) has a
    "via": {"relation": <SSM relation type>, "endpoint": "to"|"from"}, to find that asset from the bound one.

    Not translated (SSM has no concept of criticality, and computes threat likelihoods and risks
    itself): responses.threat, responses.criticality, criticalityLevel and risks.
    """
    tg_json = tg_json or {}
    responses = tg_json.get("responses") or {}
    targets = []

    asset_type = (tg_json.get("asset") or {}).get("type")
    if asset_type not in mappings.ASSET_TYPES:
        raise TranslationError(f"TrustGuard asset type '{asset_type}' has no mapping in mappings.py")

    unmapped = set()
    for r in responses.get("tw_property") or []:
        prop, level = r.get("referencedEntity"), mappings.level(r.get("answer"))
        if r.get("property") != "impact" or not prop or level is None:
            logger.warning("[trustguard.translate] skipping invalid tw_property response: %s", r)
            continue
        consequences = mappings.CONSEQUENCES.get(asset_type, {}).get(prop)
        if not consequences:
            unmapped.add(prop)
            continue
        for c in consequences:
            targets.append(_linked({"kind": "impact", "property": c.ssm_name, "value": level,
                                    "tg_property": prop}, c.via))
    if unmapped:
        logger.warning("[trustguard.translate] no SSM consequence for %s on TrustGuard asset type '%s'",
                       sorted(unmapped), asset_type)

    unmapped = set()
    for r in responses.get("control") or []:
        prop, enabled = r.get("ontologyUri"), _yes_no(r.get("answer"))
        if r.get("property") != "implementation" or not prop or enabled is None:
            logger.warning("[trustguard.translate] skipping invalid control response: %s", r)
            continue
        if prop not in mappings.CONTROLS:
            unmapped.add(prop)
            continue
        control = mappings.CONTROLS[prop]
        targets.append(_linked({"kind": "control", "property": control.ssm_name, "tg_control": prop, "value": enabled}, control.via))
    if unmapped:
        logger.warning("[trustguard.translate] no SSM control for %s", sorted(unmapped))

    # Not applied to SSM, which has no concept of criticality and computes threat likelihoods and risks itself
    logger.debug("[trustguard.translate] not translating %d threat likelihoods, %d criticality answers, %d risks",
                 len(responses.get("threat") or []), len(responses.get("criticality") or []),
                 sum(len(r or []) for r in (tg_json.get("risks") or {}).values()))

    return targets
