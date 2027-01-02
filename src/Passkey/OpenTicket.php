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
namespace MuckiAdmin2FA\Passkey;


/**
 * A ticket whose MAC, expiry, purpose, relying party and user were checked (not yet consumed).
 */
final readonly class OpenTicket
{
    public function __construct(
        public string $challenge,
        public string $purpose,
        public ?string $userId,
        public string $hash,
        public \DateTimeImmutable $expiresAt,
    ) {
    }
}
