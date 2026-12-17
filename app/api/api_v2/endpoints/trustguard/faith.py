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

import logging

from fastapi import APIRouter, HTTPException, Path, Query, Request, status
from pydantic import BaseModel

from app.core.service_token import ServiceTokenError
from app.domain.faith.trustguard.bindings import AssetTypeMismatchError
from app.domain.faith.trustguard.translate import TranslationError
from app.domain.faith.trustguard.client.trustguard_client import (
    TrustGuardError,
    TrustGuardNotFoundError,
)
from app.services.faith_service import bind_trustguard_asset, get_latest_assessment

logger = logging.getLogger(__name__)

router = APIRouter(tags=['FAITH'])


class BindRequest(BaseModel):
    asset_id: str
    external_id: str


# Plain `def`: the service does blocking HTTP, so FastAPI runs it in its threadpool.
@router.get("/faith/assessments/latest",
            responses={
                404: {"description": "No assessment found in TrustGuard for this asset."},
                502: {"description": "TrustGuard unreachable, denied access, returned an error, "
                                     "or token request failed."},
                },
            summary="Get the latest TrustGuard assessment details for an asset",
            )
def latest_assessment(
    asset_hub_id: str = Query(..., title="TrustGuard assetHubId", examples=["https://m1"]),
):
    """Return TrustGuard's latest assessment details (AssessmentStatusDto) for
    `asset_hub_id`: assessmentId, calculatedAt, stage, criticalityLevel,
    asset, responses and risks.
    """
    try:
        return get_latest_assessment(asset_hub_id)
    except TrustGuardNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except (TrustGuardError, ServiceTokenError) as e:
        logger.error("TrustGuard latest assessment failed: %s", e)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e))


@router.post("/faith/models/{model_webkey}/bind",
             responses={
                 404: {"description": "External asset not found in TrustGuard."},
                 422: {"description": "The TrustGuard asset cannot be mapped to the selected SSM asset."},
                 502: {"description": "TrustGuard unreachable or returned an error."},
                 },
             summary="Fetch TrustGuard properties and apply them to an SSM asset",
             )
def bind_asset(
    body: BindRequest,
    http_request: Request,
    model_webkey: str = Path(..., title="Model id/webkey"),
):
    """Fetch the TrustGuard properties for `external_id`, translate them
    and apply the result to the SSM asset `asset_id` as impact
    levels (on its misbehaviour sets), trustworthiness levels (on its TWAs)
    and proposed/unproposed controls (on its control sets).
    """
    try:
        return bind_trustguard_asset(
            model_webkey=model_webkey,
            asset_id=body.asset_id,
            external_id=body.external_id,
            ssm_cookie=http_request.headers.get("cookie"),
        )
    except TrustGuardNotFoundError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except (TranslationError, AssetTypeMismatchError) as e:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(e))
    except (TrustGuardError, ServiceTokenError) as e:
        logger.error("TrustGuard bind failed: %s", e)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e))
