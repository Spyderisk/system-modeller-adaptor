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

"""Service-to-service access tokens.

Calls to other portal services (e.g. TrustGuard) authenticate with a
token obtained via the OAuth2 client-credentials grant from that
service's token endpoint, cached until shortly before it expires. Works
from both the API process and Celery workers since it does not depend
on an incoming user request.
"""

import logging
import threading
import time
from typing import Optional

import requests

logger = logging.getLogger(__name__)

# Refresh this many seconds before the token actually expires.
_EXPIRY_LEEWAY = 30


class ServiceTokenError(Exception):
    """Raised when a service-account token cannot be obtained."""


class ServiceTokenProvider:
    """Thread-safe, cached OAuth2 client-credentials token provider."""

    def __init__(self, token_url: str, client_id: str, client_secret: str,
                 scope: Optional[str] = None, timeout: float = 10.0):
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._scope = scope
        self._timeout = timeout
        self._token: Optional[str] = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def get_token(self) -> str:
        with self._lock:
            if self._token and time.monotonic() < self._expires_at:
                return self._token
            data = {
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            }
            if self._scope:
                data["scope"] = self._scope
            try:
                resp = requests.post(self._token_url, data=data, timeout=self._timeout)
            except requests.RequestException as e:
                raise ServiceTokenError(f"could not reach token endpoint {self._token_url}: {e}") from e
            if resp.status_code != 200:
                raise ServiceTokenError(
                    f"token endpoint returned HTTP {resp.status_code} for client '{self._client_id}'")
            try:
                body = resp.json()
                self._token = body["access_token"]
            except (ValueError, KeyError) as e:
                raise ServiceTokenError(f"token endpoint returned no access_token: {e}") from e
            self._expires_at = time.monotonic() + int(body.get("expires_in", 60)) - _EXPIRY_LEEWAY
            logger.debug("obtained service token, expires in %ss", body.get("expires_in"))
            return self._token

    def invalidate(self) -> None:
        with self._lock:
            self._token = None
            self._expires_at = 0.0
