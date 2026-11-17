"""A fake SDK that reads an environment variable name."""
import os


def load():
    return os.environ.get("GLASSBOX_DEMO_SECRET", "")
