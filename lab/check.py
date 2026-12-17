"""Run local tests in isolated interpreters so similarly named modules do not collide."""

import subprocess
import sys
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent
    tests = [
        root / folder
        for folder in (
            ".",
            "packing",
            "packing/cost",
            "coding",
            "pull",
            "tls-audit",
            "privacy",
        )
    ]
    for path in sorted(tests):
        print(path.relative_to(root), flush=True)
        subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-q"],
            cwd=path,
            check=True,
            timeout=180,
        )


if __name__ == "__main__":
    main()
