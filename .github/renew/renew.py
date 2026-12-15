"""Re-sign snapshot and timestamp before they expire.

Targets and root are signed offline and never touched here; the run fails
when either gets close to expiry so the offline signing happens in time.
"""

import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer

ONLINE_DAYS = 21
TARGETS_WARN_DAYS = 30
ROOT_WARN_DAYS = 60

META = Path(os.environ.get("TUF_METADATA_DIR", "metadata"))
SERIALIZER = JSONSerializer(compact=False)


def latest(role: str) -> Path:
    versions = sorted(int(p.name.split(".")[0]) for p in META.glob(f"*.{role}.json"))
    if not versions:
        sys.exit(f"no {role} metadata in {META}")
    return META / f"{versions[-1]}.{role}.json"


def signer(env: str, role: str, root: Root) -> CryptoSigner:
    path = os.environ.get(env)
    if not path:
        sys.exit(f"{env} is not set")
    private = load_pem_private_key(Path(path).read_bytes(), password=None)
    public = SSlibKey.from_crypto(private.public_key())
    for keyid in root.roles[role].keyids:
        k = root.keys[keyid]
        if k.keyval == public.keyval:
            return CryptoSigner(private, SSlibKey(keyid, k.keytype, k.scheme, k.keyval))
    sys.exit(f"{env} is not a {role} key in the root")


def write(md: Metadata, path: Path) -> bytes:
    data = md.to_bytes(SERIALIZER)
    path.write_bytes(data)
    return data


def main() -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    root: Metadata[Root] = Metadata.from_file(str(latest("root")))
    targets_path = latest("targets")
    targets: Metadata[Targets] = Metadata.from_file(str(targets_path))
    snapshot: Metadata[Snapshot] = Metadata.from_file(str(latest("snapshot")))
    timestamp: Metadata[Timestamp] = Metadata.from_file(str(META / "timestamp.json"))

    problems = []
    if targets.signed.expires - now < timedelta(days=TARGETS_WARN_DAYS):
        problems.append(f"targets expires {targets.signed.expires:%Y-%m-%d}: sign a new targets offline")
    if root.signed.expires - now < timedelta(days=ROOT_WARN_DAYS):
        problems.append(f"root expires {root.signed.expires:%Y-%m-%d}: sign a new root offline")

    expires = now + timedelta(days=ONLINE_DAYS)
    tbytes = targets_path.read_bytes()

    snap = snapshot.signed
    snap.version += 1
    snap.expires = expires
    snap.meta["targets.json"] = MetaFile(
        version=targets.signed.version,
        length=len(tbytes),
        hashes={"sha256": hashlib.sha256(tbytes).hexdigest()},
    )
    snapshot.signatures.clear()
    snapshot.sign(signer("TUF_SNAPSHOT_KEY_FILE", Snapshot.type, root.signed))
    sbytes = write(snapshot, META / f"{snap.version}.snapshot.json")

    ts = timestamp.signed
    ts.version += 1
    ts.expires = expires
    ts.snapshot_meta = MetaFile(
        version=snap.version,
        length=len(sbytes),
        hashes={"sha256": hashlib.sha256(sbytes).hexdigest()},
    )
    timestamp.signatures.clear()
    timestamp.sign(signer("TUF_TIMESTAMP_KEY_FILE", Timestamp.type, root.signed))
    write(timestamp, META / "timestamp.json")

    print(f"snapshot {snap.version} and timestamp {ts.version} signed, expire {expires:%Y-%m-%dT%H:%M:%SZ}")
    warnings = os.environ.get("RENEW_WARNINGS_FILE")
    for p in problems:
        print(f"::error::{p}")
    if warnings:
        Path(warnings).write_text("".join(f"{p}\n" for p in problems))


if __name__ == "__main__":
    main()
