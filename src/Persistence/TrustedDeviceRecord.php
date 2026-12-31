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
namespace MuckiAdmin2FA\Persistence;

/**
 * Row of a remembered device. Only the hash of the device token is stored.
 */
final readonly class TrustedDeviceRecord
{
    public function __construct(
        public string $id,
        public string $userId,
        public string $tokenHash,
        public ?string $userAgent,
        public \DateTimeImmutable $expiresAt,
        public ?\DateTimeImmutable $lastUsedAt,
        public \DateTimeImmutable $createdAt,
    ) {
    }
}
