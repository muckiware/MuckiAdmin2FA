<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Persistence;

/**
 * Row of a registered passkey (the method row holds the display name and the confirmation).
 */
final readonly class PasskeyRecord
{
    /**
     * @param string       $credentialId raw bytes
     * @param string       $publicKey    PEM
     * @param list<string> $transports
     */
    public function __construct(
        public string $methodId,
        public string $userId,
        public string $credentialId,
        public string $publicKey,
        public string $rpId,
        public int $signCount,
        public ?string $aaguid,
        public array $transports,
        public \DateTimeImmutable $createdAt,
        public ?\DateTimeImmutable $updatedAt = null,
    ) {
    }
}
