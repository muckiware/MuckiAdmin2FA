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
 * Row of a login or setup challenge. Only the hash of the challenge token is stored.
 */
final readonly class ChallengeRecord
{
    /**
     * @param list<string> $scopes
     */
    public function __construct(
        public string $id,
        public string $tokenHash,
        public string $userId,
        public string $clientId,
        public array $scopes,
        public string $purpose,
        public ?string $pendingMethodId,
        public int $attempts,
        public \DateTimeImmutable $expiresAt,
        public ?\DateTimeImmutable $consumedAt,
        public \DateTimeImmutable $createdAt,
        public ?string $emailCodeHash = null,
        public ?\DateTimeImmutable $emailCodeExpiresAt = null,
        public int $emailSendCount = 0,
        public ?\DateTimeImmutable $emailLastSentAt = null,
        public ?string $webauthnChallenge = null,
    ) {
    }
}
