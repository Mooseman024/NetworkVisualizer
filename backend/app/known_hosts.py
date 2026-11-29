import os
from pathlib import Path

# Re-read on every snapshot (not cached) so edits take effect live without a
# restart - this is meant to be editable mid-exercise via the GUI's edit
# panel, not just at startup.
KNOWN_HOSTS_FILE = Path(
    os.environ.get(
        "NV_KNOWN_HOSTS_FILE",
        Path(__file__).resolve().parents[1] / "known_hosts.txt",
    )
)


def read_known_hosts_text() -> str:
    """Raw file contents, for the GUI's edit panel. Empty string if missing."""
    try:
        return KNOWN_HOSTS_FILE.read_text()
    except FileNotFoundError:
        return ""


def write_known_hosts_text(content: str) -> None:
    """Overwrite the known-hosts file with new content (the edit panel's Save)."""
    KNOWN_HOSTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    KNOWN_HOSTS_FILE.write_text(content)


def load_known_hosts() -> set[str]:
    """Parsed known-hosts set: one IP per line, '#' comments, blank lines ok.

    A missing file means "no known hosts yet", not an error - the file is
    meant to start empty/absent and get populated as the exercise goes on.
    """
    hosts = set()
    for line in read_known_hosts_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            hosts.add(line)
    return hosts
