"""Check the metadata the way the Agent does: from the pinned root, over HTTP."""

import functools
import http.server
import sys
import tempfile
import threading
from pathlib import Path

from tuf.ngclient import Updater

repo = Path(sys.argv[1]).resolve()
root = Path(sys.argv[2]).read_bytes()

handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(repo))
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_address[1]}"

with tempfile.TemporaryDirectory() as cache, tempfile.TemporaryDirectory() as out:
    u = Updater(cache, f"{base}/metadata/", out, f"{base}/targets/", bootstrap=root)
    u.refresh()
    names = list(u._trusted_set.targets.targets)
    for name in names:
        info = u.get_targetinfo(name)
        u.download_target(info)
    print(f"verified: snapshot {u._trusted_set.snapshot.version}, timestamp {u._trusted_set.timestamp.version}, {len(names)} target(s)")
server.shutdown()
