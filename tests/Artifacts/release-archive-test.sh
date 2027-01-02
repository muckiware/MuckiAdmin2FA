#!/usr/bin/env bash
# Verifies the release ZIP built by .github/workflows/release.yml:
#
#   tests/Artifacts/release-archive-test.sh ZIP [VERSION]
#
# VERSION defaults to the "version" of the composer.json in this checkout.
# Checks: one top-level folder MuckiAdmin2FA/, composer.json of the right package
# and version, the plugin class, BOTH admin artefacts (Vite for 6.7/master incl.
# every file that .vite/entrypoints.json references, Webpack for 6.6), the mini
# vendor/ (only libraries Shopware does not ship, autoloader not prepended) and no
# development files (tests, CI, docs, node_modules, lock/env files ...).
#
# tests/ is export-ignored, so this script is never part of the ZIP; run it from
# the checkout. Needs bash (3.2 is enough), unzip and jq.
set -euo pipefail

readonly PLUGIN=MuckiAdmin2FA
readonly PACKAGE=muckiware/admin-2fa-plugin
readonly ADMIN=src/Resources/public/administration
readonly BUNDLE_BASE=/bundles/muckiadmin2fa/administration/
# Anchored at the plugin folder (after stripping MuckiAdmin2FA/).
readonly FORBIDDEN='^src/Resources/config/services_test\.|^(tests|\.github|docs|bin|node_modules|var|\.superpowers)(/|$)|(^|/)node_modules/|(^|/)\.env($|\.)|(^|/)composer\.lock$|(^|/)\.DS_Store$|(^|/)\.phpunit\.result\.cache$|^(phpunit(\.unit)?\.xml(\.dist)?|phpstan\.neon|CLAUDE\.md|\.gitignore|\.gitattributes)$'
readonly REQUIRED="composer.json
README.md
CHANGELOG.md
LICENSE
src/MuckiAdmin2FA.php
src/Resources/config/services.xml
src/Resources/views/administration/index.html.twig
$ADMIN/.vite/entrypoints.json
$ADMIN/.vite/manifest.json
$ADMIN/js/mucki-admin2-f-a.js
$ADMIN/css/mucki-admin2-f-a.css
vendor/autoload.php
vendor/composer/autoload_real.php
vendor/composer/installed.json"
# Libraries Shopware ships itself: the project autoloader must provide them, never the plugin.
readonly VENDOR_FORBIDDEN='^vendor/(shopware|symfony|psr|doctrine)/'
readonly VENDOR_REQUIRED='spomky-labs/otphp bacon/bacon-qr-code'

REPOSITORY_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
FAILED=0
WORK=""

fail() {
    echo "not ok - $*" >&2
    FAILED=1
}

ok() {
    echo "ok - $*"
}

check_vendor() {
    local names=$1 root=$2 offending package bundled real
    offending=$(grep -E "$VENDOR_FORBIDDEN" <<<"$names" | cut -d/ -f1-3 | sort -u | head -10 || true)
    if [ -n "$offending" ]; then
        fail "vendor/ bundles packages Shopware ships: $(tr '\n' ' ' <<<"$offending")"
    else
        ok "vendor/ has no shopware/*, symfony/*, psr/*, doctrine/*"
    fi
    for package in $VENDOR_REQUIRED; do
        grep -q "^vendor/$package/" <<<"$names" || fail "vendor/ misses $package"
    done
    real=$root/vendor/composer/autoload_real.php
    if [ -f "$real" ]; then
        # Composer writes "$loader->register(false);" for config.prepend-autoloader=false.
        if grep -qF -- '->register(false);' "$real" && ! grep -qF -- '->register(true);' "$real"; then
            ok "vendor autoloader is appended (register(false)), the project autoloader wins"
        else
            fail "vendor/composer/autoload_real.php prepends its autoloader (prepend-autoloader must be false)"
        fi
    fi
    if [ -f "$root/vendor/composer/installed.json" ]; then
        bundled=$(jq -r '(.packages // .)[] | "#   \(.name) \(.version)"' "$root/vendor/composer/installed.json" | sort)
        echo "# bundled packages:"
        echo "$bundled"
        [ -n "$bundled" ] || fail "vendor/composer/installed.json lists no packages"
    fi
}

main() {
    if [ $# -lt 1 ] || [ $# -gt 2 ] || [ ! -f "$1" ]; then
        echo "usage: $0 ZIP [VERSION]" >&2
        exit 2
    fi
    local zip=$1 version=${2:-}
    [ -n "$version" ] || version=$(jq -r '.version // empty' "$REPOSITORY_DIR/composer.json")
    version=${version#v}

    WORK=$(mktemp -d)
    trap 'rm -rf "$WORK"' EXIT

    local all names
    all=$(unzip -Z1 "$zip" | grep -v '/$' || true)
    [ -n "$all" ] || { fail "$(basename "$zip") is empty"; exit 1; }

    if grep -qv "^$PLUGIN/" <<<"$all"; then
        fail "entries outside $PLUGIN/: $(grep -v "^$PLUGIN/" <<<"$all" | head -5 | tr '\n' ' ')"
    else
        ok "single top-level folder $PLUGIN/"
    fi
    names=$(sed -n "s|^$PLUGIN/||p" <<<"$all")

    local offending
    offending=$(grep -E "$FORBIDDEN" <<<"$names" | head -10 || true)
    if [ -n "$offending" ]; then
        fail "development files in the ZIP: $(tr '\n' ' ' <<<"$offending")"
    else
        ok "no tests, CI, docs, node_modules, lock or env files"
    fi

    local path missing=0
    while IFS= read -r path; do
        grep -qxF "$path" <<<"$names" || { fail "missing $path"; missing=1; }
    done <<<"$REQUIRED"
    [ "$missing" -ne 0 ] || ok "required files present (plugin class, Vite + Webpack artefacts)"

    unzip -q "$zip" -d "$WORK/x"
    local root=$WORK/x/$PLUGIN

    if [ -f "$root/composer.json" ]; then
        local name zversion
        name=$(jq -r '.name // empty' "$root/composer.json")
        zversion=$(jq -r '.version // empty' "$root/composer.json")
        [ "$name" = "$PACKAGE" ] || fail "composer.json name is '$name', expected $PACKAGE"
        [ "$zversion" = "$version" ] || fail "composer.json version is '$zversion', expected $version"
        [ "$name" != "$PACKAGE" ] || [ "$zversion" != "$version" ] || ok "composer.json: $PACKAGE $version"
    fi

    local entrypoints=$root/$ADMIN/.vite/entrypoints.json
    if [ -f "$entrypoints" ]; then
        local refs ref file refmissing=0
        refs=$(jq -r '.entryPoints[]? | ((.js // []) + (.css // []) + (.preload // []) + (.dynamic // []))[]' "$entrypoints")
        if [ -z "$refs" ] || ! jq -e '.entryPoints["mucki-admin2-f-a"].js | length > 0' "$entrypoints" > /dev/null; then
            fail ".vite/entrypoints.json has no JS entry for mucki-admin2-f-a"
        fi
        while IFS= read -r ref; do
            [ -n "$ref" ] || continue
            case "$ref" in
                "$BUNDLE_BASE"*) file=${ref#"$BUNDLE_BASE"} ;;
                *) fail "entrypoints.json references $ref outside $BUNDLE_BASE"; refmissing=1; continue ;;
            esac
            [ -s "$root/$ADMIN/$file" ] || { fail "entrypoints.json references $file, not in the ZIP"; refmissing=1; }
        done <<<"$refs"
        [ "$refmissing" -ne 0 ] || [ -z "$refs" ] || ok "all $(wc -l <<<"$refs" | tr -d ' ') files referenced by .vite/entrypoints.json exist"
    fi

    check_vendor "$names" "$root"

    [ ! -f "$root/$ADMIN/js/mucki-admin2-f-a.js" ] || [ -s "$root/$ADMIN/js/mucki-admin2-f-a.js" ] \
        || fail "js/mucki-admin2-f-a.js is empty"

    if [ "$FAILED" -eq 0 ]; then
        ok "$(basename "$zip"): $(wc -l <<<"$names" | tr -d ' ') files, release $version verified"
    fi
    exit "$FAILED"
}

main "$@"
