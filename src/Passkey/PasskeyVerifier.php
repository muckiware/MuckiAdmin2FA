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
 * WebAuthn ceremonies behind a seam (library adapter, replaced by a fake in unit tests).
 * All binary parameters are raw bytes; the returned options carry them base64url encoded.
 */
interface PasskeyVerifier
{
    /**
     * publicKey options for navigator.credentials.create().
     *
     * @param list<string> $excludeCredentialIds raw credential ids already registered for the user
     *
     * @return array<string, mixed>
     */
    public function creationOptions(
        RelyingParty $rp,
        string $userHandle,
        string $userName,
        string $displayName,
        array $excludeCredentialIds,
        string $challenge,
    ): array;

    /**
     * publicKey options for navigator.credentials.get().
     *
     * @param list<string> $allowCredentialIds raw credential ids, empty for discoverable credentials
     *
     * @return array<string, mixed>
     */
    public function requestOptions(RelyingParty $rp, array $allowCredentialIds, string $challenge): array;

    /**
     * @throws PasskeyException
     */
    public function verifyRegistration(RelyingParty $rp, string $clientDataJson, string $attestationObject, string $challenge): PasskeyRegistration;

    /**
     * @param string $publicKey PEM of the stored credential
     *
     * @throws PasskeyException
     *
     * @return int the signature counter reported by the authenticator
     */
    public function verifyAssertion(RelyingParty $rp, PasskeyAssertion $a, string $publicKey, string $challenge): int;
}
