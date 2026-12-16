"""Run unit tests against the source tree with Python socket access blocked."""

from pathlib import Path
import sys


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    attempts = []

    def offline(event, args):
        if event in {"socket.connect", "socket.sendto", "socket.getaddrinfo"}:
            attempts.append(event)
            raise AssertionError("This check is offline")

    sys.addaudithook(offline)
    import pytest

    result = pytest.main(["tests", "--tb=short", *sys.argv[1:]])
    print(f"Blocked network attempts: {len(attempts)}")
    return 1 if attempts else result


if __name__ == "__main__":
    sys.exit(main())
