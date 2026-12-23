#!/usr/bin/env python3
"""Make a scratch Go overlay that logs actual completed steady samples."""
import json
from pathlib import Path
import sys

out = Path(sys.argv[1]).resolve()
original = Path(__file__).resolve().parents[2] / "pkg/speedtest/window.go"
copy = out / "qa-window.go"
code = original.read_text()
old = "\tbins := binsOf(points, discard, int(window/binWidth))\n"
assert code.count(old) == 1
copy.write_text(code.replace(old, old + '''\tif window >= 15*time.Second {
		fmt.Fprintf(os.Stderr, "QA steady dir=%c begin=%s end=%s last_sample=%s bins=%d bytes=%d lost=%d\\n",
			dir, t0.Add(discard).Format(time.RFC3339Nano), t0.Add(discard+window).Format(time.RFC3339Nano),
			t0.Add(points[len(points)-1].at).Format(time.RFC3339Nano), len(bins), total, lost.Load())
	}
''').replace('"net"\n', '"net"\n\t"os"\n', 1))
(out / "window-overlay.json").write_text(json.dumps({"Replace": {str(original): str(copy)}}))
