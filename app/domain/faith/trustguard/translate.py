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


class TranslationError(Exception):
    """The TrustGuard assessment cannot be translated to SSM (reported to the user)"""


def _yes_no(answer):
    a = str(answer).strip().upper() if answer is not None else ""
    return True if a == "YES" else False if a == "NO" else None


def translate(tg_json: dict) -> list:
    """Turn a TrustGuard assessment (AssessmentStatusDto) into SSM targets.

    Applied to SSM today:
      - responses.tw_property (property "impact"): impact of losing the named trustworthiness characteristic,
        mapped to the SSM consequence with mappings.CONSEQUENCES, by the property and the TrustGuard asset type
        -> {"kind": "impact", "property": <SSM consequence, e.g. LossOfConfidentiality>, "level": <label>,
            "tg_property": <referencedEntity>, "ssm_asset_type": <SSM asset type>}
        (kind "impact_linked_asset" if the consequence belongs to another SSM asset than the bound one)
      - responses.control (property "implementation", answer YES/NO)
        -> {"kind": "control", "property": <SSM control, with mappings.CONTROLS>, "tg_control": <ontologyUri>, "enabled": bool}

    Parsed, but deliberately not applied to SSM (see apply_targets: SSM has no concept of criticality, and
    computes threat likelihoods and risks itself):
      - responses.threat (property "likelihood")
        -> {"kind": "threat_likelihood", "property": <ontologyUri>, "label": <referencedEntity>, "level": <label>}
      - responses.criticality (yes/no/other answers to the criticality questions)
        -> {"kind": "criticality_answer", "property": <question id>, "label": <question>, "answer": <raw answer>}
      - criticalityLevel (overall) -> {"kind": "criticality", "level": <label>}
      - risks (TrustGuard's own risk calculations, keyed by trustworthiness property)
        -> {"kind": "risk", "property": <threat>, "tw_property", "likelihood", "consequence", "risk_value",
            "mitigations": [{"control": <controlUri>, "status": <status>}]}
    """
    tg_json = tg_json or {}
    responses = tg_json.get("responses") or {}
    targets = []

    asset_type = (tg_json.get("asset") or {}).get("type")
    if asset_type not in mappings.CONSEQUENCES:
        raise TranslationError(f"TrustGuard asset type '{asset_type}' has no mapping in mappings.py")

    unmapped = set()
    for r in responses.get("tw_property") or []:
        prop, level = r.get("referencedEntity"), mappings.level(r.get("answer"))
        if r.get("property") != "impact" or not prop or level is None:
            logger.warning("[trustguard.translate] skipping invalid tw_property response: %s", r)
            continue
        consequences = mappings.CONSEQUENCES[asset_type].get(prop)
        if not consequences:
            unmapped.add(prop)
            continue
        for c in consequences:
            targets.append({
                # a consequence of another SSM asset (e.g. the Model Parameters of an AI Model) can't be set on the bound asset
                "kind": "impact" if c.applies_to_bound_asset else "impact_linked_asset",
                "property": c.ssm_consequence, "level": level,
                "tg_property": prop, "ssm_asset_type": c.ssm_asset_type})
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
        targets.append({"kind": "control", "property": mappings.CONTROLS[prop], "tg_control": prop, "enabled": enabled})
    if unmapped:
        logger.warning("[trustguard.translate] no SSM control for %s", sorted(unmapped))

    for r in responses.get("threat") or []:
        prop, level = r.get("ontologyUri"), mappings.level(r.get("answer"))
        if r.get("property") != "likelihood" or not prop or level is None:
            logger.warning("[trustguard.translate] skipping invalid threat response: %s", r)
            continue
        targets.append({"kind": "threat_likelihood", "property": prop, "label": r.get("referencedEntity"), "level": level})

    for r in responses.get("criticality") or []:
        if r.get("questionId") is None or r.get("answer") is None:
            logger.warning("[trustguard.translate] skipping invalid criticality response: %s", r)
            continue
        targets.append({"kind": "criticality_answer", "property": str(r["questionId"]),
                        "label": r.get("referencedEntity"), "answer": r["answer"]})

    if tg_json.get("criticalityLevel") is not None:
        level = mappings.level(tg_json["criticalityLevel"])
        if level is None:
            logger.warning("[trustguard.translate] skipping invalid criticalityLevel: %s", tg_json["criticalityLevel"])
        else:
            targets.append({"kind": "criticality", "property": "criticalityLevel", "level": level})

    for tw_property, risks in (tg_json.get("risks") or {}).items():
        for risk in risks or []:
            if not risk.get("threat"):
                logger.warning("[trustguard.translate] skipping invalid risk: %s", risk)
                continue
            targets.append({
                "kind": "risk", "property": risk["threat"], "tw_property": risk.get("twProperty") or tw_property,
                "likelihood": mappings.level(risk.get("threatLikelihood")), "consequence": mappings.level(risk.get("consequenceLevel")),
                "risk_value": mappings.level(risk.get("riskValue")),
                "mitigations": [{"control": m.get("controlUri"), "status": m.get("status")}
                                for m in risk.get("mitigations") or []]})

    return targets
