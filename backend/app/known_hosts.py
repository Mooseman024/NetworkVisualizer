import os
from pathlib import Path

# Re-read on every snapshot (not cached) so edits take effect live without a
# restart - this is meant to be editable mid-exercise, including eventually
# through a GUI-triggered terminal, not just at startup.
KNOWN_HOSTS_FILE = Path(
    os.environ.get(
        "NV_KNOWN_HOSTS_FILE",
        Path(__file__).resolve().parents[1] / "known_hosts.txt",
    )
)


def load_known_hosts() -> set[str]:
    """Read the known-hosts file: one IP per line, '#' comments, blank lines ok.

    A missing file means "no known hosts yet", not an error - the file is
    meant to start empty/absent and get populated as the exercise goes on.
    """
    try:
        lines = KNOWN_HOSTS_FILE.read_text().splitlines()
    except FileNotFoundError:
        return set()

    hosts = set()
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if line:
            hosts.add(line)
    return hosts
