#!/bin/sh

set -eu

module_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output_dir=${1:-"$module_root/dist"}
mkdir -p "$output_dir"

node "$module_root/tests/package-check.mjs"

version=$(node -p "require('$module_root/module.json').version")
archive="$output_dir/ModuleAuthentikSSO.$version.zip"
temporary_dir=$(mktemp -d "$output_dir/.ModuleAuthentikSSO.$version.XXXXXX")
temporary_archive="$temporary_dir/ModuleAuthentikSSO.$version.zip"
trap 'rm -f "$temporary_archive"; rmdir "$temporary_dir" 2>/dev/null || true' EXIT HUP INT TERM

(
    cd "$module_root"
    find . -type f \
        ! -path './.git/*' \
        ! -path './.github/*' \
        ! -path './dist/*' \
        ! -path './tests/*' \
        ! -name '.DS_Store' \
        ! -name '.gitignore' \
        -print | LC_ALL=C sort | zip -X -q "$temporary_archive" -@
)

mv -f "$temporary_archive" "$archive"
rmdir "$temporary_dir"
trap - EXIT HUP INT TERM
(cd "$output_dir" && shasum -a 256 "$(basename -- "$archive")" > "$(basename -- "$archive").sha256")
echo "Created $archive"
echo "Created $archive.sha256"
