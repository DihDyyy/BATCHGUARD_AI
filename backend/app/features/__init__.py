"""Versioned Feature Extraction package for BatchGuard AI."""

from app.features.extractor import (
    BatchFeatureExtractor,
    extract_feature_vector,
    extract_features_dict,
)
from app.features.schema import (
    FEATURE_DIMENSION,
    FEATURE_GROUPS,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    get_feature_schema_hash,
    get_feature_schema_metadata,
    validate_feature_vector,
)

__all__ = [
    "BatchFeatureExtractor",
    "FEATURE_DIMENSION",
    "FEATURE_GROUPS",
    "FEATURE_NAMES",
    "FEATURE_SCHEMA_VERSION",
    "extract_feature_vector",
    "extract_features_dict",
    "get_feature_schema_hash",
    "get_feature_schema_metadata",
    "validate_feature_vector",
]
