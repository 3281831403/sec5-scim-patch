"""Public interface for the sec5-scim-patch exercise."""

from .patch import (
    apply_batch,
    apply_patch,
    diff_paths,
    parse_patch,
    validate_patch,
)

__all__ = [
    "parse_patch",
    "validate_patch",
    "apply_patch",
    "diff_paths",
    "apply_batch",
]