import subprocess
import sys

def main() -> int:
    command = [sys.executable, "-m", "pytest", "-v", "tests"]
    print("Running EIoMT-Trust semantic validation suite...")
    return subprocess.run(command, check=False).returncode

if __name__ == "__main__":
    raise SystemExit(main())
