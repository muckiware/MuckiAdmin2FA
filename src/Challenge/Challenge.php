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
namespace MuckiAdmin2FA\Challenge;

/**
 * A resolved, still usable challenge.
 */
final readonly class Challenge
{
    /**
     * @param list<string> $scopes
     */
    public function __construct(
        public string $id,
        public string $userId,
        public string $clientId,
        public array $scopes,
        public string $purpose,
        public ?string $pendingMethodId,
        public \DateTimeImmutable $expiresAt,
        public ?string $webauthnChallenge = null,
    ) {
    }
}
