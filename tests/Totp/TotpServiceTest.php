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

use MuckiAdmin2FA\Totp\TotpService;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;

final class TotpServiceTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const TS = 1_800_000_030; // exactly on a step boundary (divisible by 30)

    private function code(int $ts): string
    {
        return TOTP::createFromSecret(self::SECRET)->at($ts);
    }

    private function now(int $ts = self::TS): \DateTimeImmutable
    {
        return (new \DateTimeImmutable())->setTimestamp($ts);
    }

    public function testGeneratesBase32SecretOf160Bit(): void
    {
        $secret = (new TotpService())->generateSecret();
        static::assertMatchesRegularExpression('/^[A-Z2-7]{32}$/', $secret);
    }

    public function testAcceptsCurrentStep(): void
    {
        static::assertSame(intdiv(self::TS, 30), (new TotpService())->verify(self::SECRET, $this->code(self::TS), null, $this->now()));
    }

    public function testAcceptsPreviousAndNextStep(): void
    {
        $service = new TotpService();
        $step = intdiv(self::TS, 30);
        static::assertSame($step - 1, $service->verify(self::SECRET, $this->code(self::TS - 30), null, $this->now()));
        static::assertSame($step + 1, $service->verify(self::SECRET, $this->code(self::TS + 30), null, $this->now()));
    }

    public function testRejectsTwoStepsAway(): void
    {
        $service = new TotpService();
        static::assertNull($service->verify(self::SECRET, $this->code(self::TS - 60), null, $this->now()));
        static::assertNull($service->verify(self::SECRET, $this->code(self::TS + 60), null, $this->now()));
    }

    public function testRejectsReplayOfLastUsedStep(): void
    {
        $step = intdiv(self::TS, 30);
        static::assertNull((new TotpService())->verify(self::SECRET, $this->code(self::TS), $step, $this->now()));
    }

    public function testRejectsStepOlderThanLastUsedStep(): void
    {
        $step = intdiv(self::TS, 30);
        static::assertNull((new TotpService())->verify(self::SECRET, $this->code(self::TS - 30), $step, $this->now()));
    }

    public function testAcceptsNewerStepThanLastUsed(): void
    {
        $step = intdiv(self::TS, 30);
        static::assertSame($step + 1, (new TotpService())->verify(self::SECRET, $this->code(self::TS + 30), $step, $this->now()));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidCodes')]
    public function testRejectsNonNumericAndWrongLength(string $code): void
    {
        static::assertNull((new TotpService())->verify(self::SECRET, $code, null, $this->now()));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidCodes(): iterable
    {
        yield 'empty' => [''];
        yield 'letters' => ['abcdef'];
        yield 'short' => ['12345'];
        yield 'long' => ['1234567'];
        yield 'with space' => ['123 456'];
        yield 'trailing newline' => ["123456\n"];
    }

    public function testProvisioningUriContainsIssuerAndLabel(): void
    {
        $uri = (new TotpService())->provisioningUri(self::SECRET, 'admin@example.com', 'My Shop');
        static::assertStringStartsWith('otpauth://totp/', $uri);
        static::assertStringContainsString('issuer=My%20Shop', $uri);
        static::assertStringContainsString('admin%40example.com', $uri);
        static::assertStringContainsString('period=30', $uri);
        static::assertStringContainsString('digits=6', $uri);
        static::assertStringContainsString('secret=' . self::SECRET, $uri);
    }

    public function testColonInLabelAndIssuerIsSanitised(): void
    {
        $uri = (new TotpService())->provisioningUri(self::SECRET, 'shop:admin', 'Shop: Outlet');
        $parts = parse_url($uri);
        static::assertIsArray($parts);
        $path = rawurldecode(ltrim((string) $parts['path'], '/'));
        static::assertSame(1, substr_count($path, ':'), 'only the issuer:label separator may remain');
        static::assertSame('Shop Outlet:shop admin', $path);
        parse_str((string) $parts['query'], $query);
        static::assertSame('Shop Outlet', $query['issuer']);
    }

    public function testEmptyLabelAndIssuerFallBack(): void
    {
        $uri = (new TotpService())->provisioningUri(self::SECRET, '  ', ':');
        $parts = parse_url($uri);
        static::assertIsArray($parts);
        static::assertSame('Shopware:admin', rawurldecode(ltrim((string) $parts['path'], '/')));
        static::assertStringContainsString('issuer=Shopware', $uri);
        static::assertSame(1, substr_count($uri, 'period=30'));
        static::assertSame(1, substr_count($uri, 'digits=6'));
    }

    public function testEncodedColonIsSanitised(): void
    {
        $uri = (new TotpService())->provisioningUri(self::SECRET, 'a%3Ab', 'x%3ay');
        $parts = parse_url($uri);
        static::assertIsArray($parts);
        static::assertSame('x y:a b', rawurldecode(ltrim((string) $parts['path'], '/')));
    }
}
