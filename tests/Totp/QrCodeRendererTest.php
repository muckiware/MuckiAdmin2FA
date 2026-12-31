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
namespace MuckiAdmin2FA\tests\Totp;

use MuckiAdmin2FA\Totp\QrCodeRenderer;
use PHPUnit\Framework\TestCase;

final class QrCodeRendererTest extends TestCase
{
    public function testReturnsSvg(): void
    {
        $svg = (new QrCodeRenderer())->svg('otpauth://totp/Shop:admin?secret=JBSWY3DPEHPK3PXP&issuer=Shop');
        static::assertMatchesRegularExpression('/^(<\?xml|<svg)/', $svg);
        static::assertStringContainsString('</svg>', $svg);
    }
}
