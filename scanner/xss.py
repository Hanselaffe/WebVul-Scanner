"""Compatibility shim for the retired reflected-XSS probe."""

RETIRED_RESULT = (
    "NOT_TESTED: the historical active XSS reflection payload probe was removed. "
    "Use an authorized specialist scanner or manual assessment when active testing is required."
)


def scan(url: str) -> str:
    del url
    return RETIRED_RESULT
