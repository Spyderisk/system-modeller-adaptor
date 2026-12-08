##///////////////////////////////////////////////////////////////////////
##
## TrustGuard -> Spyderisk mapping tables.
##
##///////////////////////////////////////////////////////////////////////

import re
from typing import NamedTuple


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


class Consequence(NamedTuple):
    ssm_asset_type: str                  # type of the SSM asset that has the consequence
    ssm_consequence: str                 # the misbehaviour (consequence type) label in SSM
    applies_to_bound_asset: bool = True  # False: the consequence is of another SSM asset than the bound one


# TrustGuard asset type -> TrustGuard property (referencedEntity of its "impact" answers) -> SSM consequences
CONSEQUENCES = {
    "MODEL": {
        # Not implemented yet in the SSM domain model
        "SAFE": [Consequence("MLModel", "LossOfSafety")],
        # Not implemented yet in the SSM domain model: needs a link from the AI Model to the Model Parameters (data asset)
        "SECURE_CONFIDENTIALITY": [Consequence("AI Model (Model Parameters)", "LossOfConfidentiality", False)],
        "SECURE_INTEGRITY": [Consequence("AI Model (Model Parameters)", "LossOfIntegrity", False)],
        # Not implemented yet in the SSM domain model
        "SECURE_AVAILABILITY": [Consequence("MLModel", "LossOfAvailability")],
        "RESILIENT": [Consequence("MLModel", "LossOfRobustness")],
    },
    # TODO: use TrustGuard's names for the dataset asset types, and SSM's names for the SSM asset types
    "Dataset (Training / Fine-tuning / Testing)": {
        "SECURE_CONFIDENTIALITY": [Consequence("Data (Training)", "LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Consequence("Data (Training)", "LossOfIntegrity")],
    },
    "Dataset (Input)": {
        "SECURE_CONFIDENTIALITY": [Consequence("Data (Input)", "LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Consequence("Data (Input)", "LossOfIntegrity")],
        "SECURE_AVAILABILITY": [Consequence("Data (Input)", "LossOfAvailability")],
    },
    "Dataset (Output)": {
        "SECURE_CONFIDENTIALITY": [Consequence("Data (Output)", "LossOfConfidentiality")],
        "SECURE_INTEGRITY": [Consequence("Data (Output)", "LossOfIntegrity")],
        "SECURE_AVAILABILITY": [Consequence("Data (Output)", "LossOfAvailability")],
    },
}

# TrustGuard control (ontologyUri, e.g. "ID066") -> SSM control label
# TODO: fill in once the mapping is known
CONTROLS = {}
