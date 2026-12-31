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

use MuckiAdmin2FA\Core\Defaults;
use OTPHP\TOTP;
use ParagonIE\ConstantTime\Base32;

/**
 * TOTP secret generation, provisioning URI and code verification with replay protection.
 */
final readonly class TotpService
{
    private const SECRET_BYTES = 20; // 160 bit

    public function generateSecret(): string
    {
        return Base32::encodeUpperUnpadded(random_bytes(self::SECRET_BYTES));
    }

    public function provisioningUri(string $secret, string $label, string $issuer): string
    {
        $uri = $this->totp($secret)
            ->withLabel($this->sanitise($label, 'admin'))
            ->withIssuer($this->sanitise($issuer, 'Shopware'))
            ->getProvisioningUri();

        // otphp omits parameters equal to the RFC defaults; make them explicit for all authenticator apps.
        return $this->withExplicitParameter($this->withExplicitParameter($uri, 'period', Defaults::TOTP_PERIOD), 'digits', Defaults::TOTP_DIGITS);
    }

    /**
     * @return int|null the matched time step (> $lastUsedStep), or null if invalid or replayed
     */
    public function verify(string $secret, string $code, ?int $lastUsedStep, \DateTimeImmutable $now): ?int
    {
        if (preg_match('/^[0-9]{' . Defaults::TOTP_DIGITS . '}$/D', $code) !== 1) {
            return null;
        }

        $totp = $this->totp($secret);
        $current = intdiv($now->getTimestamp(), Defaults::TOTP_PERIOD);
        for ($step = $current - Defaults::TOTP_WINDOW; $step <= $current + Defaults::TOTP_WINDOW; ++$step) {
            if ($lastUsedStep !== null && $step <= $lastUsedStep) {
                continue;
            }
            if (hash_equals($totp->at($step * Defaults::TOTP_PERIOD), $code)) {
                return $step;
            }
        }

        return null;
    }

    private function totp(string $secret): TOTP
    {
        return TOTP::createFromSecret($secret);
    }

    private function sanitise(string $value, string $fallback): string
    {
        $clean = trim((string) preg_replace('/\s+/u', ' ', str_ireplace([':', '%3A'], ' ', $value)));

        return $clean === '' ? $fallback : $clean;
    }

    private function withExplicitParameter(string $uri, string $name, int $value): string
    {
        if (preg_match('/[?&]' . $name . '=/', $uri) === 1) {
            return $uri;
        }

        return $uri . '&' . $name . '=' . $value;
    }
}
