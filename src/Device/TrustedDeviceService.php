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
namespace MuckiAdmin2FA\Device;

use MuckiAdmin2FA\Persistence\TrustedDeviceRecord;
use MuckiAdmin2FA\Persistence\TrustedDeviceStorage;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * "Remember this device": issues random device tokens and stores only their SHA-256 hash.
 */
final readonly class TrustedDeviceService
{
    private const TOKEN_BYTES = 32;
    private const USER_AGENT_MAX_LENGTH = 255;

    public function __construct(
        private Settings $settings,
        private Clock $clock,
        private TrustedDeviceStorage $storage,
    ) {
    }

    /**
     * @return string|null the plaintext token, or null if remembering devices is disabled
     */
    public function remember(string $userId, ?string $userAgent): ?string
    {
        $days = $this->settings->getRememberDeviceDays();
        if ($days <= 0) {
            return null;
        }

        $token = rtrim(strtr(base64_encode(random_bytes(self::TOKEN_BYTES)), '+/', '-_'), '=');
        $now = $this->clock->now();
        $this->storage->insert(new TrustedDeviceRecord(
            Uuid::randomHex(),
            $userId,
            self::hash($token),
            $userAgent === null ? null : mb_substr($userAgent, 0, self::USER_AGENT_MAX_LENGTH),
            $now->modify('+' . $days . ' days'),
            null,
            $now,
        ));

        return $token;
    }

    public function isTrusted(string $userId, ?string $token): bool
    {
        if ($token === null || $token === '') {
            return false;
        }

        // "0 = off" also disables devices remembered earlier; a shortened setting applies to old tokens, too.
        $days = $this->settings->getRememberDeviceDays();
        if ($days <= 0) {
            return false;
        }

        $now = $this->clock->now();
        $device = $this->storage->findValid($userId, self::hash($token), $now);
        if ($device === null || $device->createdAt->modify('+' . $days . ' days') <= $now) {
            return false;
        }

        // Shown as "last used" in the profile; only the gate calls this, right before tokens are issued.
        $this->storage->markUsed($userId, $device->id, $now);

        return true;
    }

    /**
     * @return list<TrustedDeviceRecord>
     */
    public function list(string $userId): array
    {
        return $this->storage->listForUser($userId);
    }

    public function revoke(string $userId, string $deviceId): void
    {
        $this->storage->delete($userId, $deviceId);
    }

    public function revokeAll(string $userId): void
    {
        $this->storage->deleteAllForUser($userId);
    }

    private static function hash(string $token): string
    {
        return hash('sha256', $token);
    }
}
