# errors.py: one friendly error type for bad input (wrong file, bad URL, repo without
# package.json, clone failure). The message is written for the end user.


class IngestionError(Exception):
    """Raised when the uploaded file or GitHub link cannot be used.

    Example message: "Please upload package.json or package-lock.json."
    """
