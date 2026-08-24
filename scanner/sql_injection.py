"""Compatibility shim for the retired SQL-injection probe."""

RETIRED_RESULT = (
    "NOT_TESTED: the historical active SQL-injection payload probe was removed. "
    "Use an authorized specialist scanner or manual assessment when active testing is required."
)


def scan(url: str) -> str:
    del url
    return RETIRED_RESULT
