#!/usr/bin/env bash
# Assemble the Orchard app tree from a finished flatpak-builder build directory.
#
#   packaging/orchard/assemble-tree.sh [build-dir]
#
# Copies files/, export/ and metadata into packaging/orchard/tree, leaving out
# what Orchard should not ship: the split debug symbols and their extension
# entry, the build-only [Build] section, and the AppStream snippet that
# orchard-publish generates itself.
set -euo pipefail

build_dir="${1:-build-dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tree="${here}/tree"
app_id="money.scruple.wallet"

for part in files export metadata; do
  [[ -e "${build_dir}/${part}" ]] || { echo "missing ${build_dir}/${part}: run flatpak-builder first" >&2; exit 1; }
done

rm -rf "${tree}"
mkdir -p "${tree}"
cp -a "${build_dir}/files" "${tree}/files"
cp -a "${build_dir}/export" "${tree}/export"

rm -rf "${tree}/files/lib/debug"
rmdir --ignore-fail-on-non-empty "${tree}/files/lib" 2>/dev/null || true
rm -f "${tree}/files/share/app-info/xmls/${app_id}.xml.gz"

# Keep [Application] and [Context] (and any bus policy); drop the debug
# extension and [Build], which only describe the flatpak-builder run.
awk '
  /^\[/ { skip = ($0 ~ /^\[Extension .*\.Debug\]$/ || $0 == "[Build]") }
  !skip
' "${build_dir}/metadata" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}' > "${tree}/metadata"

echo "Assembled ${tree}:"
cat "${tree}/metadata"
