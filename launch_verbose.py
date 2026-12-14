"""Launch backend.main with a stderr mirror on the mitmproxy logger so any
hidden startup error becomes visible. Otherwise identical to backend.main."""
import asyncio
import logging
import sys


class Mirror(logging.Handler):
    def emit(self, record):
        if record.levelno >= logging.ERROR:
            print(f"[MIRRORED MITMPROXY ERROR] {record.getMessage()}", file=sys.stderr, flush=True)


logging.getLogger("mitmproxy").addHandler(Mirror())

from backend.main import main  # noqa: E402

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
