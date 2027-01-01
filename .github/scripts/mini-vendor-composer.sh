#!/usr/bin/env bash
# Writes the composer.json of the mini vendor/ that the release ZIP ships (used by release.yml).
#
#   .github/scripts/mini-vendor-composer.sh PLUGIN_COMPOSER_JSON SHOP_DIR... > composer.json
#
# Each SHOP_DIR holds composer.json + composer.lock of a Shopware project (6.6 and 6.7 build shops).
# "Shipped by Shopware" = every locked package reachable from the project's root requires WITHOUT this
# plugin (the build shops have the plugin installed, so otphp & co. are in their locks only because of it).
# Packages shipped by ALL given shops go into "replace" and are not bundled; the plugin's requires
# without php, ext-* and shopware/* go into "require" and are ALWAYS bundled, even if the build shops ship
# them: older patch releases may not (6.6.10.34 ships paragonie/constant_time_encoding, 6.6.10.5 does not).
# prepend-autoloader=false lets the project's autoloader win when the project has a library itself.
set -euo pipefail

if [ $# -lt 2 ]; then
    echo "usage: $0 PLUGIN_COMPOSER_JSON SHOP_DIR..." >&2
    exit 2
fi
plugin_json=$1
shift
plugin_name=$(jq -r '.name' "$plugin_json")

shipped() {
    local dir=$1
    jq -n --arg plugin "$plugin_name" \
        --slurpfile project "$dir/composer.json" --slurpfile lock "$dir/composer.lock" '
        ($lock[0].packages | map({key: .name, value: ((.require // {}) | keys)}) | from_entries) as $graph
        | def grow($set): ($set + [$set[] | ($graph[.] // [])[]]) | unique;
          def closure($set): grow($set) as $next | if ($next | length) == ($set | length) then $set else closure($next) end;
          closure($project[0].require | keys | map(select(. != $plugin)))
        | map(select($graph[.] != null))'
}

common=$(shipped "$1")
shift
for dir in "$@"; do
    common=$(jq -n --argjson a "$common" --argjson b "$(shipped "$dir")" '$a - ($a - $b)')
done

jq -n --slurpfile plugin "$plugin_json" --argjson shipped "$common" '
    ($plugin[0].require | with_entries(select(
        .key != "php" and (.key | startswith("ext-") | not) and (.key | startswith("shopware/") | not)))) as $direct
    | {
    name: "muckiware/admin-2fa-plugin-release-vendor",
    description: "Libraries bundled in the MuckiAdmin2FA release ZIP (generated, not committed)",
    type: "project",
    license: "MIT",
    require: $direct,
    replace: ($shipped - ($direct | keys) | map({key: ., value: "*"}) | from_entries),
    config: {
        platform: {php: "8.3"},
        "prepend-autoloader": false,
        "optimize-autoloader": true,
        "allow-plugins": false
    }
}'
