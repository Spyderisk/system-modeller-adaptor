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
## NOTE: the TrustGuard -> Spyderisk *names* are not mapped yet: "property" is
## TrustGuard's own identifier (e.g. SECURE_CONFIDENTIALITY, ID066).
##
##///////////////////////////////////////////////////////////////////////

import logging
import re

logger = logging.getLogger(__name__)

# TrustGuard qualitative levels -> Spyderisk level labels
LEVEL_MAP = {
    "NEGLIGIBLE": "Negligible",
    "VERY_LOW": "Very Low",
    "LOW": "Low",
    "MEDIUM": "Medium",
    "HIGH": "High",
    "VERY_HIGH": "Very High",
}


# Lookup ignoring case and separators: "VERY_HIGH", "Very High" and "VeryHigh" all find "Very High"
_LEVEL_LOOKUP = {k.replace("_", ""): v for k, v in LEVEL_MAP.items()}


def _level(answer):
    return _LEVEL_LOOKUP.get(re.sub(r"[^A-Za-z]", "", str(answer)).upper()) if answer is not None else None


def _yes_no(answer):
    a = str(answer).strip().upper() if answer is not None else ""
    return True if a == "YES" else False if a == "NO" else None


def translate(tg_json: dict) -> list:
    """Turn a TrustGuard assessment (AssessmentStatusDto) into SSM targets.

    Applied to SSM today:
      - responses.tw_property (property "impact"): impact of losing the named trustworthiness characteristic
        -> {"kind": "impact", "property": <referencedEntity>, "level": <label>}
      - responses.control (property "implementation", answer YES/NO)
        -> {"kind": "control", "property": <ontologyUri, e.g. ID066>, "label": <referencedEntity>, "enabled": bool}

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

    for r in responses.get("tw_property") or []:
        prop, level = r.get("referencedEntity"), _level(r.get("answer"))
        if r.get("property") != "impact" or not prop or level is None:
            logger.warning("[trustguard.translate] skipping invalid tw_property response: %s", r)
            continue
        targets.append({"kind": "impact", "property": prop, "level": level})

    for r in responses.get("control") or []:
        prop, enabled = r.get("ontologyUri"), _yes_no(r.get("answer"))
        if r.get("property") != "implementation" or not prop or enabled is None:
            logger.warning("[trustguard.translate] skipping invalid control response: %s", r)
            continue
        targets.append({"kind": "control", "property": prop, "label": r.get("referencedEntity"), "enabled": enabled})

    for r in responses.get("threat") or []:
        prop, level = r.get("ontologyUri"), _level(r.get("answer"))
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
        level = _level(tg_json["criticalityLevel"])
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
                "likelihood": _level(risk.get("threatLikelihood")), "consequence": _level(risk.get("consequenceLevel")),
                "risk_value": _level(risk.get("riskValue")),
                "mitigations": [{"control": m.get("controlUri"), "status": m.get("status")}
                                for m in risk.get("mitigations") or []]})

    logger.info("[trustguard.translate]: %d targets: %s", len(targets),
                {k: sum(1 for t in targets if t["kind"] == k) for k in sorted({t["kind"] for t in targets})})
    return targets
