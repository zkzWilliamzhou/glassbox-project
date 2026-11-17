"""A pure-stdlib program. Nothing external should appear in its provenance."""
import os


def main():
    with open(__file__, "r", encoding="utf-8") as handle:
        handle.read(1)
    print("clean:", os.path.basename(__file__))


if __name__ == "__main__":
    main()
