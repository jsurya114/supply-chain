# json_loader.py: turn file text into a Python dict, with friendly errors.
import json
from typing import Any

from app.parsing.errors import DependencyParseError


def load_json_object(text: str, file_label: str) -> dict[str, Any]:
    """Parse JSON text and make sure the top level is an object ({...}).

    Takes: the file text and a label for error messages, e.g. "package.json".
    Returns: the parsed dict.
    Example: load_json_object('{"name": "demo"}', "package.json") -> {"name": "demo"}
    """
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        raise DependencyParseError(
            f"{file_label} is not valid JSON (line {error.lineno}). "
            "Please upload the original, unedited file."
        ) from error

    if not isinstance(parsed, dict):
        raise DependencyParseError(f"{file_label} must contain a JSON object, not a list or a value.")
    return parsed
