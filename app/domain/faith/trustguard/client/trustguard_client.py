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
## TrustGuard client (PROTOTYPE).
##
## Makes the outbound HTTP request to the TrustGuard service for a given
## asset id and returns its JSON.
##
##///////////////////////////////////////////////////////////////////////

import logging
from typing import Optional, Protocol
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)


class TokenProvider(Protocol):
    def get_token(self) -> str: ...
    def invalidate(self) -> None: ...


class TrustGuardError(Exception):
    """Raised when the TrustGuard service cannot be reached or returns an error."""


class TrustGuardNotFoundError(TrustGuardError):
    """Raised when TrustGuard has no asset with the requested id."""


class TrustGuardClient:
    """Thin client around the TrustGuard REST service."""

    def __init__(self, base_url: str, timeout: float = 10.0,
                 token_provider: Optional[TokenProvider] = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token_provider = token_provider

    def _headers(self) -> dict:
        if self.token_provider is None:
            return {}
        return {"Authorization": f"Bearer {self.token_provider.get_token()}"}

    def _get(self, url: str) -> requests.Response:
        try:
            return requests.get(url, headers=self._headers(), timeout=self.timeout)
        except requests.RequestException as e:
            raise TrustGuardError(f"could not reach TrustGuard at {url}: {e}") from e

    def _get_json(self, url: str, what: str) -> dict:
        """GET `url` and return its JSON; `what` names the resource in errors."""
        logger.info("[trustguard] GET %s", url)
        resp = self._get(url)

        # A cached token may have been revoked; refresh once and retry.
        if resp.status_code == 401 and self.token_provider is not None:
            self.token_provider.invalidate()
            resp = self._get(url)

        if resp.status_code == 404:
            raise TrustGuardNotFoundError(f"TrustGuard has no {what}")
        if resp.status_code == 403:
            raise TrustGuardError(
                f"TrustGuard denied access to {what} (HTTP 403): check the client's roles")
        if resp.status_code != 200:
            raise TrustGuardError(f"TrustGuard returned HTTP {resp.status_code} for {what}")
        try:
            return resp.json()
        except ValueError as e:
            raise TrustGuardError(f"TrustGuard returned invalid JSON: {e}") from e

    def get_asset(self, name: str) -> dict:
        """Fetch TrustGuard's properties for an asset name."""
        return self._get_json(f"{self.base_url}/assets/{name}", f"asset '{name}'")

    def get_latest_assessment_details(self, asset_hub_id: str) -> dict:
        """Fetch the latest TrustGuard assessment (AssessmentStatusDto) for an asset.

        `asset_hub_id` is TrustGuard's `assetHubId`; it is sent as a single,
        fully percent-encoded path segment (e.g. https://m1 -> https%3A%2F%2Fm1).
        """
        url = f"{self.base_url}/assessment/latest/details/{quote(asset_hub_id, safe='')}"
        return self._get_json(url, f"assessment for asset hub id '{asset_hub_id}'")
