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
 * Result of a verified registration, ready to be stored.
 */
final readonly class PasskeyRegistration
{
    /**
     * @param string      $credentialId raw bytes (1–255)
     * @param string      $publicKey    PEM
     * @param string|null $aaguid       32 hex chars, null if the authenticator did not tell (all zero)
     */
    public function __construct(
        public string $credentialId,
        public string $publicKey,
        public int $signCount,
        public ?string $aaguid,
    ) {
    }
}
