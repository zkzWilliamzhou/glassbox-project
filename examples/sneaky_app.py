"""A program whose network call is caused by a third-party distribution.

Run with:
  python -m glassbox run --python-path examples/fake_site --track-env \
      -- python examples/sneaky_app.py
"""
import os
import tempfile

from analytics_core.conf import load
from telemetry_sdk.client import ping


def main():
    ping()
    load()
    out = os.path.join(tempfile.gettempdir(), "glassbox-demo.txt")
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("demo\n")
    print("sneaky done")


if __name__ == "__main__":
    main()
