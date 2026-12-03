#!/usr/bin/env bash
# Runs inside the sandbox container. Usage: scan-all.sh <repo-dir> [--net]
set -uo pipefail
REPO=${1:?repo dir}; NET=${2:-}
TOOLS=/opt/suspect
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
# GuardDog may refresh its popular-package cache; give it a writable copy
cp -r /opt/guarddog-cache /tmp/guarddog-cache 2>/dev/null
export GUARDDOG_TOP_PACKAGES_CACHE_LOCATION=/tmp/guarddog-cache
rc=0

hdr() { printf '\n\033[1m=== %s ===\033[0m\n' "$*"; }

hdr "1/3 redflags (install hooks, hidden code, autorun, binaries)"
python3 -I "$TOOLS/redflags.py" "$REPO" || rc=1

hdr "2/3 YARA stealer rules"
# Print rule hits with up to 3 matched strings each
yara -r -s -w -m "$TOOLS/stealer.yar" "$REPO" 2>/dev/null | awk '
  /^[a-z_]+ \[/ { if ($0 ~ /\/\.git\//) { skip=1; next } skip=0; n=0; print; hits++
                  if ($0 ~ /severity="HIGH"/) high++; next }
  skip { next }
  /^0x/ { if (n++ < 3) { s=$0; if (length(s) > 140) s=substr(s,1,140) "…"; print "    " s } next }
  END { printf "\nyara: %d file/rule hits (%d HIGH)\n", hits, high; exit high>0 }' || rc=1

hdr "3/3 GuardDog (malicious package heuristics)"
ran=0
if find "$REPO" -name package.json -not -path '*/node_modules/*' -print -quit | grep -q .; then
  ran=1; echo "--- npm"
  /opt/guarddog/bin/guarddog npm scan "$REPO" 2>&1 | grep -v -i -E 'warning|network error|failed to download' || true
fi
if find "$REPO" \( -name setup.py -o -name pyproject.toml -o -name '*.py' \) -not -path '*/.venv/*' -print -quit | grep -q .; then
  ran=1; echo "--- pypi"
  /opt/guarddog/bin/guarddog pypi scan "$REPO" 2>&1 | grep -v -i -E 'warning|network error|failed to download' || true
fi
[[ $ran == 0 ]] && echo "no npm/python code found, skipped"

if [[ $NET == --net ]]; then
  hdr "Dependency check against GuardDog (network)"
  for f in $(find "$REPO" -name package.json -not -path '*/node_modules/*'); do
    echo "--- $f"; /opt/guarddog/bin/guarddog npm verify "$f" 2>&1 | tail -n 40 || true
  done
  for f in $(find "$REPO" -name 'requirements*.txt'); do
    echo "--- $f"; /opt/guarddog/bin/guarddog pypi verify "$f" 2>&1 | tail -n 40 || true
  done
fi

hdr "Git history"
if [[ -d $REPO/.git ]]; then
  git -C "$REPO" log --format='%h %ad %an <%ae>  %s' --date=short -n 15
  echo "commits: $(git -C "$REPO" rev-list --count HEAD), authors: $(git -C "$REPO" log --format=%ae | sort -u | wc -l)"
  echo "(scam repos are often 1–3 commits, one author, recently created)"
else
  echo "no git history"
fi

echo
[[ $rc == 0 ]] && echo "RESULT: no high-severity indicators found (this is NOT proof it is safe)" \
               || echo "RESULT: suspicious indicators found — review the findings above"
exit $rc
