"""Print local status on consoles with limited character encodings."""

import sys


def print_status(message: str) -> None:
    try:
        print(message, flush=True)
    except UnicodeEncodeError as error:
        encoding = getattr(sys.stdout, "encoding", None) or error.encoding
        escaped = message.encode(encoding, "backslashreplace").decode(encoding)
        print(escaped, flush=True)
