"""
Functions for exporting UniFi device information to various formats.

This module provides simple export utilities for UniFi device data,
allowing export to CSV, JSON, and Python dictionaries without external dependencies.
"""

import csv
import dataclasses
import json
from typing import Any, Dict, List, Optional, TypeVar

from .models.device import UnifiDevice
from .models.site import UnifiSite
from .logging import get_logger

logger = get_logger(__name__)

T = TypeVar("T", UnifiDevice, UnifiSite)

#: Ways to treat fields a model doesn't define (its ``_extra_fields``) on export.
#: ``"model"`` keeps each model's own ``to_dict()`` output; ``"merge"`` adds every
#: unknown field at the top level, masking unknown ``x_`` fields (UniFi's prefix
#: for secrets); ``"omit"`` keeps only the fields the model defines.
EXTRA_FIELD_MODES = ("model", "merge", "omit")

_MASK = "********"


def _apply_extra_fields(item: Any, data: Dict[str, Any], mode: str) -> Dict[str, Any]:
    """Apply an ``extra_fields`` mode to one converted model (see ``to_dict_list``)."""
    if mode == "model" or not dataclasses.is_dataclass(item) or isinstance(item, type):
        return data

    # Containers: apply the mode to each nested model (UnifiHealth subsystems).
    subsystems = getattr(item, "subsystems", None)
    if isinstance(subsystems, dict):
        return {
            key: _apply_extra_fields(subsystems[key], value, mode)
            if key in subsystems and isinstance(value, dict) else value
            for key, value in data.items()
        }

    model_fields = {f.name for f in dataclasses.fields(item)}
    extras = getattr(item, "_extra_fields", None) or {}
    result = {k: v for k, v in data.items() if k != "_extra_fields"}

    # Nested lists of models, such as a device's LLDP entries.
    for f in dataclasses.fields(item):
        nested = getattr(item, f.name, None)
        converted = result.get(f.name)
        if (
            isinstance(nested, list) and nested and isinstance(converted, list)
            and len(nested) == len(converted)
            and all(dataclasses.is_dataclass(entry) for entry in nested)
        ):
            result[f.name] = [
                _apply_extra_fields(entry, value, mode) if isinstance(value, dict) else value
                for entry, value in zip(nested, converted)
            ]

    if mode == "omit":
        return {k: v for k, v in result.items() if k in model_fields}
    for key, value in extras.items():
        if key in model_fields:
            continue
        result[key] = _MASK if key.startswith("x_") and value not in (None, "") else value
    return result


def _check_mode(extra_fields: str) -> None:
    if extra_fields not in EXTRA_FIELD_MODES:
        raise ValueError(
            f"extra_fields must be one of {', '.join(EXTRA_FIELD_MODES)}; got {extra_fields!r}"
        )


class UnifiEncoder(json.JSONEncoder):
    def default(self, obj):
        if hasattr(obj, "to_dict") and callable(getattr(obj, "to_dict")):
            return obj.to_dict()
        try:
            return super().default(obj)
        except TypeError:
            return str(obj)


def to_dict_list(items: List[T], *, extra_fields: str = "model") -> List[Dict[str, Any]]:
    """
    Convert a list of UniFi model objects to a list of dictionaries.

    This is useful for further processing or serialization. Objects are
    converted with their ``to_dict()`` method and dictionaries are passed
    through. Other dataclasses fall back to ``dataclasses.asdict()``; anything
    else is skipped with a warning.

    Models disagree on what ``to_dict()`` does with fields they don't define:
    some merge them, sites nest them under ``_extra_fields``, others leave them
    out. ``extra_fields`` makes that uniform when you need it. Dictionaries from
    ``raw=True`` calls are never changed.

    Args:
        items: List of UniFi model objects (UnifiDevice or UnifiSite)
        extra_fields: ``"model"`` (default) keeps each model's own output;
            ``"merge"`` adds every unknown field at the top level, with unknown
            ``x_`` fields masked; ``"omit"`` keeps only the fields the model defines.

    Returns:
        List of dictionaries with standardized structure
    """
    _check_mode(extra_fields)
    result = []

    for item in items:
        if hasattr(item, "to_dict") and callable(getattr(item, "to_dict")):
            result.append(_apply_extra_fields(item, item.to_dict(), extra_fields))
        elif isinstance(item, dict):
            result.append(item)
        elif dataclasses.is_dataclass(item) and not isinstance(item, type):
            result.append(_apply_extra_fields(item, dataclasses.asdict(item), extra_fields))
        else:
            logger.warning(
                f"Skipping {type(item).__name__} in export: it has no to_dict() "
                "and is not a dict or dataclass"
            )

    return result


def _flatten_dict(
    d: Dict[str, Any], parent_key: str = "", sep: str = "_"
) -> Dict[str, Any]:
    """
    Flatten nested dictionaries using a separator.

    Args:
        d: Dictionary to flatten
        parent_key: Key of the parent dictionary (used in recursion)
        sep: Separator to use between keys (default: '_')

    Returns:
        Flattened dictionary with no nested structures
    """
    items = []
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            items.extend(_flatten_dict(v, new_key, sep=sep).items())
        elif isinstance(v, list):
            if v and all(isinstance(i, dict) for i in v):
                for i, item in enumerate(v):
                    items.extend(_flatten_dict(item, f"{new_key}_{i}", sep=sep).items())
            else:
                items.append((new_key, ", ".join(str(i) for i in v)))
        else:
            items.append((new_key, v))

    return dict(items)


def export_csv(
    items: List[T],
    path: str,
    fields: Optional[List[str]] = None,
    flatten_nested: bool = False,
    *,
    extra_fields: str = "model",
) -> None:
    """
    Export UniFi objects to a CSV file.

    Args:
        items: List of UniFi model objects (UnifiDevice or UnifiSite)
        path: Path where the CSV file will be saved
        fields: Optional list of specific fields to include in the export.
                If not provided, all fields will be exported.
        flatten_nested: Whether to flatten nested structures using dot notation (default: False)
                        For example, uplink.type becomes uplink_type
        extra_fields: How to treat fields a model doesn't define; see ``to_dict_list``.
    """
    item_dicts = to_dict_list(items, extra_fields=extra_fields)

    if not item_dicts:
        with open(path, "w", newline="", encoding="utf-8") as csvfile:
            csvfile.write("")
        return

    if flatten_nested:
        item_dicts = [_flatten_dict(item) for item in item_dicts]
        item_dicts = [d for d in item_dicts if d]
        if not item_dicts:
            with open(path, "w", newline="", encoding="utf-8") as csvfile:
                csvfile.write("")
            return

    if fields:
        final_fields = fields
    else:
        final_fields = list(item_dicts[0].keys())

    with open(path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=final_fields, extrasaction="ignore")
        writer.writeheader()

        writer.writerows(item_dicts)


def export_json(
    items: List[T], path: str, indent: int = 2, *, extra_fields: str = "model"
) -> None:
    """
    Export UniFi objects to a JSON file.

    Args:
        items: List of UniFi model objects (UnifiDevice or UnifiSite)
        path: Path where the JSON file will be saved
        indent: Number of spaces for indentation in the JSON file (default: 2)
        extra_fields: How to treat fields a model doesn't define; see ``to_dict_list``.
    """
    item_dicts = to_dict_list(items, extra_fields=extra_fields)

    with open(path, "w", encoding="utf-8") as jsonfile:
        json.dump(item_dicts, jsonfile, indent=indent, cls=UnifiEncoder)
