#!/usr/bin/env bash
# Prints the CHANGELOG.md section of one version (release notes for release.yml).
#
#   .github/scripts/changelog-section.sh VERSION [CHANGELOG]
#
# The section starts at a heading like "### [0.1.0]", "## 0.1.0" or "## [v0.1.0] - 2027-01-01"
# and ends at the next version heading; sub-headings such as "### Added" stay in the section.
# Prints nothing (exit 0) when the version has no section, so the caller can fall back.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 VERSION [CHANGELOG]" >&2
    exit 2
fi
version=${1#v}
changelog=${2:-CHANGELOG.md}
[ -f "$changelog" ] || exit 0

awk -v version="$version" '
    function heading_version(line,    v) {
        if (line !~ /^#+[ \t]*\[?v?[0-9]+\.[0-9]+\.[0-9]+\]?([ \t]|$)/) {
            return ""
        }
        v = line
        sub(/^#+[ \t]*\[?v?/, "", v)
        sub(/[^0-9.].*$/, "", v)
        return v
    }
    {
        v = heading_version($0)
        if (found && v != "") { exit }
        if (v == version) { found = 1; next }
        if (!found) { next }
        # Drop leading and trailing blank lines, keep inner ones.
        if ($0 ~ /^[ \t]*$/) { if (printed) { blank++ } ; next }
        while (blank > 0) { print ""; blank-- }
        print
        printed = 1
    }
' "$changelog"
