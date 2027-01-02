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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Email\EmailAddress;
use PHPUnit\Framework\TestCase;

final class EmailAddressTest extends TestCase
{
    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function maskProvider(): array
    {
        return [
            'normal' => ['t.freyda@example.org', 't***@example.org'],
            'short' => ['a@b.de', 'a***@b.de'],
            'no at' => ['kaputt', '***'],
            'empty' => ['', '***'],
            'two at' => ['a@b@c.de', '***'],
            'empty local' => ['@b.de', '***'],
            'empty domain' => ['a@', '***'],
            'leading space' => [' a@b.de', 'a***@b.de'],
            'trailing space' => ['a@b.de ', 'a***@b.de'],
            'multibyte' => ['ünal@example.org', 'ü***@example.org'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('maskProvider')]
    public function testMask(string $input, string $expected): void
    {
        static::assertSame($expected, EmailAddress::mask($input));
    }

    public function testNormaliseTrimsAndLowercases(): void
    {
        static::assertSame('a@b.de', EmailAddress::normalise(' A@B.DE '));
        static::assertSame('ü@b.de', EmailAddress::normalise('Ü@B.de'));
    }

    public function testFingerprintIgnoresCaseAndWhitespace(): void
    {
        static::assertSame(EmailAddress::fingerprint('A@b.de', 's'), EmailAddress::fingerprint('a@B.de ', 's'));
        static::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', EmailAddress::fingerprint('a@b.de', 's'));
    }

    public function testFingerprintDiffersPerSecretAndAddress(): void
    {
        static::assertNotSame(EmailAddress::fingerprint('a@b.de', 's1'), EmailAddress::fingerprint('a@b.de', 's2'));
        static::assertNotSame(EmailAddress::fingerprint('a@b.de', 's'), EmailAddress::fingerprint('c@b.de', 's'));
    }
}
