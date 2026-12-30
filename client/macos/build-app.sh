#!/bin/bash
# Builds "Pocket Relay.app" from the files in this directory.   ./build-app.sh [TARGET DIRECTORY, default: ./build]
# The app is not signed. On the Mac that built it, it opens without a warning; to hand it to others, sign and notarise it.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; OUT="${1:-$HERE/build}/Pocket Relay.app"
[ ! -e "$OUT" ] || { echo "$OUT exists already. Move it away first." >&2; exit 1; }
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources"
cp "$HERE/pocket-relay" "$HERE/dialog.js" "$HERE/filter.pl" "$OUT/Contents/Resources/"
cp "$HERE/Info.plist" "$OUT/Contents/"
# shellcheck disable=SC2016  # to be expanded by the app
printf '#!/bin/bash\nexec /bin/bash "$(dirname "$0")/../Resources/pocket-relay" app\n' > "$OUT/Contents/MacOS/start"
chmod 755 "$OUT/Contents/MacOS/start" "$OUT/Contents/Resources/pocket-relay"
plutil -lint -s "$OUT/Contents/Info.plist"
echo "$OUT"
