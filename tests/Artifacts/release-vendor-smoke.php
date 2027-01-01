<?php declare(strict_types=1);
/**
 * Runtime smoke test of the mini vendor/ in the release ZIP (run by release.yml, not part of the ZIP).
 *
 *   php tests/Artifacts/release-vendor-smoke.php PLUGIN_DIR [STAND_IN_AUTOLOAD]
 *
 * PLUGIN_DIR is the unpacked MuckiAdmin2FA/ folder. STAND_IN_AUTOLOAD is the autoloader of a throwaway
 * project with only the packages the bundle leaves to Shopware (composer "replace") but still needs at runtime
 * (psr/clock, symfony/deprecation-contracts). It is registered first, like a shop's autoloader.
 * Passes when TOTP generation/verification and a QR SVG work and every bundled class comes from PLUGIN_DIR/vendor.
 */

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;
use OTPHP\TOTP;

function fail(string $message): never
{
    fwrite(STDERR, 'not ok - ' . $message . PHP_EOL);
    throw new RuntimeException($message);
}

$pluginDir = realpath($argv[1] ?? '');
if ($pluginDir === false || !is_file($pluginDir . '/vendor/autoload.php')) {
    fail('usage: php release-vendor-smoke.php PLUGIN_DIR [STAND_IN_AUTOLOAD]');
}
if (isset($argv[2])) {
    require $argv[2];
}
require $pluginDir . '/vendor/autoload.php';

// No clock, like src/Totp/TotpService.php: otphp then uses its internal PSR clock and trigger_deprecation().
$totp = TOTP::generate();
$totp->setLabel('smoke@example.test');
$totp->setIssuer('MuckiAdmin2FA');
$code = $totp->now();
if (preg_match('/^\d{6}$/', $code) !== 1 || !$totp->verify($code)) {
    fail('TOTP code ' . $code . ' was not generated/verified');
}
echo 'ok - TOTP generated and verified' . PHP_EOL;

$renderer = new ImageRenderer(new RendererStyle(200), new SvgImageBackEnd());
$svg = (new Writer($renderer))->writeString($totp->getProvisioningUri());
if (!str_starts_with(ltrim($svg), '<?xml') || !str_contains($svg, '<svg')) {
    fail('QR code is not an SVG');
}
echo 'ok - QR SVG rendered (' . strlen($svg) . ' bytes)' . PHP_EOL;

$vendorDir = $pluginDir . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR;
$bundled = [TOTP::class, Writer::class, DASPRiD\Enum\AbstractEnum::class, ParagonIE\ConstantTime\Base32::class];
foreach ($bundled as $class) {
    $file = (string) (new ReflectionClass($class))->getFileName();
    if (!str_starts_with($file, $vendorDir)) {
        fail($class . ' was loaded from ' . $file . ', not from the bundled vendor/');
    }
}
echo 'ok - ' . count($bundled) . ' bundled classes loaded from the ZIP vendor/' . PHP_EOL;
