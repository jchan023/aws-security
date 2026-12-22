#!/usr/bin/env bash
# Build the HTML (and, if Chrome is installed, PDF) posture report from a
# markdown file written in the format of report/posture-report-template.md.
#   report/build-report.sh my-report.md [output-dir]
set -euo pipefail
src="${1:?usage: build-report.sh report.md [output-dir]}"
outdir="${2:-$(dirname "$src")}"
base="$(basename "${src%.md}")"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$outdir"
python3 "$here/md2html.py" "$src" "$outdir/$base.html" "AWS Security Posture Report"
echo "wrote $outdir/$base.html"
for chrome in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" google-chrome chromium; do
  if command -v "$chrome" >/dev/null 2>&1 || [[ -x "$chrome" ]]; then
    "$chrome" --headless --disable-gpu --no-pdf-header-footer \
      --print-to-pdf="$outdir/$base.pdf" "file://$(cd "$outdir" && pwd)/$base.html" >/dev/null 2>&1 \
      && echo "wrote $outdir/$base.pdf"
    break
  fi
done
