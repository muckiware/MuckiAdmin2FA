<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2026 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Totp;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;

/**
 * Renders a provisioning URI as an inline SVG QR code.
 */
final readonly class QrCodeRenderer
{
    private const SIZE = 240;

    public function svg(string $uri): string
    {
        $renderer = new ImageRenderer(new RendererStyle(self::SIZE), new SvgImageBackEnd());

        return (new Writer($renderer))->writeString($uri);
    }
}
