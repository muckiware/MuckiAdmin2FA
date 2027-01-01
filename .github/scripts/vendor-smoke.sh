#!/usr/bin/env bash
# Runtime smoke test of the mini vendor/ in the release ZIP, without Shopware (used by release.yml).
#
#   .github/scripts/vendor-smoke.sh ZIP SHOP_DIR WORK_DIR
#
# Unpacks ZIP into WORK_DIR. Packages the bundle needs but leaves to Shopware ("replace", e.g. psr/clock,
# symfony/deprecation-contracts) are installed as stand-ins into WORK_DIR/shop, pinned to the versions in
# SHOP_DIR/composer.lock (use the oldest supported shop, 6.6). Then tests/Artifacts/release-vendor-smoke.php
# loads the stand-ins first (like a shop) and the ZIP's vendor/autoload.php. Needs php (8.3), composer, jq, unzip.
set -euo pipefail

if [ $# -ne 3 ]; then
    echo "usage: $0 ZIP SHOP_DIR WORK_DIR" >&2
    exit 2
fi
zip=$1
lock=$2/composer.lock
work=$3
repository_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)

mkdir -p "$work/zip" "$work/shop"
unzip -q "$zip" -d "$work/zip"
plugin_dir=$work/zip/MuckiAdmin2FA
installed=$plugin_dir/vendor/composer/installed.json

# Requires of the bundled packages that are not bundled themselves (and no php/ext-*) = provided by Shopware.
jq -n --slurpfile installed "$installed" --slurpfile lock "$lock" '
    ($installed[0] | (.packages // .)) as $bundled
    | ($bundled | map(.name)) as $names
    | ([$bundled[] | (.require // {}) | keys[]] | unique
        | map(select(. != "php" and (startswith("ext-") | not) and (. as $n | $names | index($n) | not)))) as $needed
    | ($lock[0].packages | map({key: .name, value: .version}) | from_entries) as $versions
    | {
        name: "muckiware/admin-2fa-release-smoke-shop",
        description: "Stand-ins for packages the shop provides (release smoke test only)",
        require: ($needed | map({key: ., value: ($versions[.] // error("\(.) is not in the shop lock"))}) | from_entries),
        config: {platform: {php: "8.3"}, "allow-plugins": false}
    }' > "$work/shop/composer.json"

echo "# stand-ins for packages the shop provides:"
jq -r '.require | to_entries[] | "#   \(.key) \(.value)"' "$work/shop/composer.json"

if [ "$(jq '.require | length' "$work/shop/composer.json")" -gt 0 ]; then
    composer install -d "$work/shop" --no-dev --no-scripts --no-interaction --no-progress --quiet
    php "$repository_dir/tests/Artifacts/release-vendor-smoke.php" "$plugin_dir" "$work/shop/vendor/autoload.php"
else
    php "$repository_dir/tests/Artifacts/release-vendor-smoke.php" "$plugin_dir"
fi
