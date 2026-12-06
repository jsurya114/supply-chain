# errors.py: one friendly error type for everything that can go wrong while
# reading dependency files. The API layer (Step 5) turns it into a clear message.


class DependencyParseError(Exception):
    """Raised when a dependency file is missing, malformed or unsupported.

    The message is written for the end user, e.g.
    "package-lock.json is not valid JSON (line 3). Please upload the original file."
    """
