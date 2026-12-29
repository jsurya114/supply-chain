# errors.py: the ways asking the npm registry can go wrong. Each one is handled differently:
#   RegistryUnavailable  down, too slow, rate limiting us, or answering nonsense: "try again later"
#   PackageNotFound      the registry has never heard of it (404): a real answer, "no data"
#   RequestRejected      the registry refused this one request (other 4xx): not an outage, "no data"
#   ResponseTooLarge     the answer is bigger than our limit, so we stopped reading it


class RegistryError(Exception):
    """Base class, so one `except RegistryError` catches them all."""


class RegistryUnavailable(RegistryError):
    """The registry could not give an answer right now. Never remembered, so the next scan tries again."""


class PackageNotFound(RegistryError):
    """HTTP 404 or 410: no such package (or version)."""


class RequestRejected(RegistryError):
    """HTTP 4xx other than 404: the registry will not answer this request, and asking again will not help."""


class ResponseTooLarge(RegistryError):
    """The answer is bigger than the size limit in config.py."""
