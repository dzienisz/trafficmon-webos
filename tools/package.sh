#!/bin/sh
# Builds the .ipk and its Homebrew Channel manifest into a folder (default: dist).
# Needs ares-package from @webos-tools/cli on PATH, and node.
set -e
OUT=${1:-dist}
cd "$(dirname "$0")/.."

ID=$(node -p "require('./app/appinfo.json').id")
VERSION=$(node -p "require('./app/appinfo.json').version")
TITLE=$(node -p "require('./app/appinfo.json').title")
DESCRIPTION=$(node -p "require('./app/appinfo.json').appDescription")
REPO=https://github.com/dzienisz/trafficmon-webos

# One version everywhere: the page has the service start the bundled daemon again when the one
# that runs reports another version.
grep -q "^var VERSION = '$VERSION';" app/index.html || { echo "app/index.html does not say version $VERSION" >&2; exit 1; }
grep -q "^VERSION = '$VERSION'" service/daemon/trafficmon.py || { echo "the daemon does not say version $VERSION" >&2; exit 1; }

# Only what the TV needs goes into the package, from a clean copy (no __pycache__, no .DS_Store).
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/app" "$STAGE/service/daemon"
cp app/appinfo.json app/index.html app/icon.png LICENSE "$STAGE/app/"
cp service/package.json service/services.json service/service.js "$STAGE/service/"
cp service/daemon/trafficmon.py service/daemon/boot.sh "$STAGE/service/daemon/"
chmod 755 "$STAGE/service/daemon/trafficmon.py" "$STAGE/service/daemon/boot.sh"

mkdir -p "$OUT"
rm -f "$OUT"/*.ipk "$OUT"/*.manifest.json
# -n: the service's JavaScript goes in as it is written, readable on the TV
ares-package -n "$STAGE/app" "$STAGE/service" -o "$OUT"

IPK="${ID}_${VERSION}_all.ipk"
SHA=$(shasum -a 256 "$OUT/$IPK" 2>/dev/null || sha256sum "$OUT/$IPK")
SHA=${SHA%% *}
SIZE=$(wc -c < "$OUT/$IPK" | tr -d ' ')

cat > "$OUT/$ID.manifest.json" <<MANIFEST
{
  "id": "$ID",
  "version": "$VERSION",
  "type": "web",
  "title": "$TITLE",
  "appDescription": "$DESCRIPTION",
  "iconUri": "https://raw.githubusercontent.com/dzienisz/trafficmon-webos/main/app/icon.png",
  "sourceUrl": "$REPO",
  "rootRequired": true,
  "ipkUrl": "$IPK",
  "ipkHash": { "sha256": "$SHA" },
  "ipkSize": $SIZE
}
MANIFEST
echo "Built $OUT/$IPK ($SIZE bytes) and $OUT/$ID.manifest.json"
