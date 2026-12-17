##///////////////////////////////////////////////////////////////////////
##
## TrustGuard -> Spyderisk mapping tables.
##
##///////////////////////////////////////////////////////////////////////

import re
from typing import NamedTuple, Optional


def _normalise(level) -> str:
    """Ignore case and separators: "VERY_HIGH", "Very High" and "VeryHigh" are the same level"""
    return re.sub(r"[^A-Za-z]", "", str(level)).upper()


# TrustGuard level -> SSM level label
_LEVELS = {
    "NEGLIGIBLE": "Negligible",
    "VERY_LOW": "Very Low",
    "LOW": "Low",
    "MEDIUM": "Medium",
    "HIGH": "High",
    "VERY_HIGH": "Very High",
}
_LEVEL_LOOKUP = {_normalise(k): v for k, v in _LEVELS.items()}


def level(answer):
    """The SSM level label for a TrustGuard level, or None if it is not a known level"""
    return _LEVEL_LOOKUP.get(_normalise(answer)) if answer is not None else None


class Via(NamedTuple):
    """How to reach the SSM asset of a mapped item (consequence, TWA, control) from the bound asset:
    the (single) asset that is linked to it by an SSM relation"""
    relation: str  # local name of the SSM relation type in the domain model
    endpoint: str  # where the target asset is on the relation: "to" (bound asset -relation-> target) or "from" (target -relation-> bound asset)


class Mapped(NamedTuple):
    """The SSM item (consequence, TWA or control) a TrustGuard item is mapped to"""
    ssm_name: str                        # its label in SSM
    via: Optional[Via] = None            # None: the item is on the bound asset; otherwise on the asset linked to it by this relation


# The model parameters (weights) of an MLModel: the Data asset the MLModel hasParameters
MODEL_PARAMETERS = Via("hasParameters", "to")

# TrustGuard asset type -> the SSM asset type it is bound to
# TODO: fill in marked entries with proper values
ASSET_TYPES = {
    "AIModel": "MLModel",
    "Dataset (Training / Fine-tuning / Testing)": "Data (Training)", #TODO
    "Dataset (Input)": "Data (Input)",   #TODO
    "Dataset (Output)": "Data (Output)", #TODO
}

# TrustGuard asset type -> TrustGuard property (referencedEntity of its "impact" answers) -> SSM consequences (Mapped)
CONSEQUENCES = {
    "AIModel": {
        # Not implemented yet in the SSM domain model
        "SAFE": [Mapped("LossOfSafety")],
        # The model parameters are a data asset linked from the MLModel
        "SECURE_CONFIDENTIALITY": [Mapped("LossOfConfidentiality", MODEL_PARAMETERS)],
        "SECURE_INTEGRITY": [Mapped("LossOfIntegrity", MODEL_PARAMETERS)],
        # Not implemented yet in the SSM domain model
        "SECURE_AVAILABILITY": [Mapped("LossOfAvailability")],
        "RESILIENT": [Mapped("LossOfRobustness")],
    },
    "Dataset (Training / Fine-tuning / Testing)": {
        "SECURE_CONFIDENTIALITY": [Mapped("LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Mapped("LossOfIntegrity")],
    },
    "Dataset (Input)": {
        "SECURE_CONFIDENTIALITY": [Mapped("LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Mapped("LossOfIntegrity")],
        "SECURE_AVAILABILITY": [Mapped("LossOfAvailability")],
    },
    "Dataset (Output)": {
        "SECURE_CONFIDENTIALITY": [Mapped("LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Mapped("LossOfIntegrity")],
        "SECURE_AVAILABILITY": [Mapped("LossOfAvailability")],
    },
}

# TrustGuard control -> SSM control (Mapped)
# TODO: fill in once the mapping is known
CONTROLS = {}

# TrustGuard trustworthiness property -> SSM trustworthiness attribute (Mapped)
# TrustGuard does not send trustworthiness levels yet (translate() does not use this); filled in once it does
TWAS = {}
