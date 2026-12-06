# errors.py: one friendly error type for problems while talking to vulnerability
# databases (timeouts, rate limits, server errors). The API turns it into a message.


class VulnerabilityLookupError(Exception):
    """Raised when a vulnerability database cannot be reached or answers badly.

    Example message: "OSV.dev is rate limiting us. Please wait a minute and scan again."
    """
