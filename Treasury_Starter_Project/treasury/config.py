"""Shared, non-secret project configuration."""
from pathlib import Path
import json

GROUP = "16008286"   # <-- your real IDs here

CERT_VALIDITY_DAYS = 365

HOST = "127.0.0.1"
SERVER_PORT = 5050
MALLORY_PORT = 6000
MAX_FRAME_BYTES = 4 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10
LOG_DIR = Path("runtime") / "logs"
DATA_DIR = Path("runtime") / "data"

DEFAULT_T = 3
DEFAULT_N = 5
MEMBER_NAMES = tuple(f"M{i}" for i in range(1, DEFAULT_N + 1))

WEAKNESS_NAMES = {
    "unsigned-handshake", "fixed-nonce", "short-challenge", "no-nonce",
    "no-proof", "no-share-check", "unsigned-ballots",
}


def validate_group() -> None:
    if not GROUP or GROUP.startswith("REPLACE-"):
        raise RuntimeError("Set GROUP in treasury/config.py before running the project")

def write_group_params(t: int, n: int) -> None:
    """Persist t and n to runtime/data/group_params.json so the server can
    discover the threshold/count without being restarted when the founder
    re-runs with different values."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / "group_params.json"
    path.write_text(
        json.dumps({"t": t, "n": n, "members": [f"M{i}" for i in range(1, n + 1)]}),
        encoding="utf-8",
    )


def load_group_params() -> tuple[int, int, list[str]]:
    """Read (t, n, member_names) from runtime/data/group_params.json, falling
    back to the defaults in this module if the founder hasn't run yet."""
    path = DATA_DIR / "group_params.json"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        t, n = int(data["t"]), int(data["n"])
        return t, n, list(data["members"])
    return DEFAULT_T, DEFAULT_N, list(MEMBER_NAMES)

