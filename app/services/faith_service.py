##///////////////////////////////////////////////////////////////////////
##
## © University of Southampton
## Digital Health and Biomedical Engineering (DHBE),
## IT Innovation Centre, 2026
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
##      Created Date :          2026-11-09
##      Created for Project :   FAITH
##
##///////////////////////////////////////////////////////////////////////

"""Application/orchestration layer for FAITH.

This module is the only place allowed to coordinate domain logic
(``app.domain``) with infrastructure concerns (config, service tokens,
Celery dispatch, Redis bookkeeping). ``api`` calls in from the transport
side, ``workers`` call in from the Celery side; neither talks to
``app.domain`` directly.
"""

import json
import logging
from functools import lru_cache
from typing import Optional

from app.core.config2 import settings
from app.core.service_token import ServiceTokenProvider
from app.domain.faith.trustguard.bindings import (apply_changes, check_asset_type, make_ssm_client, report,
                                                  resolve_targets)
from app.domain.faith.trustguard.client.trustguard_client import TrustGuardClient
from app.domain.faith.trustguard.translate import translate

logger = logging.getLogger(__name__)


@lru_cache
def _trustguard_token_provider() -> Optional[ServiceTokenProvider]:
    if not settings.trustguard_auth_enabled:
        return None
    return ServiceTokenProvider(
        token_url=settings.trustguard_token_url,
        client_id=settings.trustguard_client_id,
        client_secret=settings.trustguard_client_secret,
        scope=settings.trustguard_token_scope,
        timeout=settings.trustguard_timeout,
    )


def get_trustguard_client() -> TrustGuardClient:
    return TrustGuardClient(
        base_url=str(settings.trustguard_url),
        timeout=settings.trustguard_timeout,
        token_provider=_trustguard_token_provider(),
    )


def get_latest_assessment(asset_hub_id: str) -> dict:
    """Return TrustGuard's latest assessment details for `asset_hub_id`.

    Raises TrustGuardError / ServiceTokenError if TrustGuard cannot be queried.
    """
    details = get_trustguard_client().get_latest_assessment_details(asset_hub_id)
    logger.info("[trustguard] latest assessment for '%s': %s",
                asset_hub_id, json.dumps(details, default=str))
    return details


def bind_trustguard_asset(*, model_webkey: str, asset_id: str, external_id: str,
                          ssm_cookie: Optional[str]) -> dict:
    """Fetch the latest TrustGuard assessment of the asset hub id `external_id`, translate it and
    apply the result to the SSM asset `asset_id`.

    Raises TrustGuardError / ServiceTokenError if TrustGuard cannot be queried, and TranslationError /
    AssetTypeMismatchError if its asset cannot be mapped to the SSM asset;
    SSM-side failures are reported in the returned summary's "errors".
    """
    # 1. Get the latest assessment of the asset from TrustGuard
    tg_json = get_trustguard_client().get_latest_assessment_details(external_id)
    # 2. Translate the TrustGuard assessment into targets in SSM terms (static mapping)
    targets = translate(tg_json)

    ssm = make_ssm_client(ssm_cookie)
    # 3. Resolve the targets in the SSM model: check the asset type, find the assets and items to change
    check_asset_type(ssm, model_webkey, asset_id, tg_json["asset"]["type"])
    changes, unmatched, errors = resolve_targets(ssm, model_webkey, asset_id, targets)
    # 4. Apply the changes to SSM in bulk
    written, write_errors = apply_changes(ssm, model_webkey, changes)
    # 5. Report what was written
    applied = report(written, unmatched, errors + write_errors)

    logger.info("[trustguard.bind] applied %d TWAs, %d impacts, %d controls, %d unmatched, %d errors",
                len(applied["twas"]), len(applied["impacts"]), len(applied["controls"]),
                len(applied["unmatched"]), len(applied["errors"]))
    for err in applied["errors"]:
        logger.warning("[trustguard.bind] ERROR DETAIL: %s", err)

    responses = tg_json.get("responses") or {}
    return {
        "asset_id": asset_id,
        "external_id": external_id,
        # how many impacts and controls TrustGuard sent, to compare with what was applied
        "received": {"impacts": len(responses.get("tw_property") or []),
                     "controls": len(responses.get("control") or [])},
        "translated": targets,
        "applied": applied,
    }
