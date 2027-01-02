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

use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Service\Settings;

/**
 * PasskeyVerifier on lbuchs/webauthn. Stricter than the library: the clientDataJSON origin must equal the relying
 * party origin exactly (the library accepts subdomains), user verification and presence are always required, and
 * the challenge is always ours (the library's own challenge is never used). Options are built here, so no state of
 * the library leaks into them.
 */
final readonly class LbuchsPasskeyVerifier implements PasskeyVerifier
{
    private const TYPE_CREATE = 'webauthn.create';
    private const TYPE_GET = 'webauthn.get';
    private const ALG_ES256 = -7;
    private const ALG_EDDSA = -8;
    private const ALG_RS256 = -257;

    public function __construct(private Settings $settings)
    {
    }

    public function creationOptions(
        RelyingParty $rp,
        string $userHandle,
        string $userName,
        string $displayName,
        array $excludeCredentialIds,
        string $challenge,
    ): array {
        return [
            'rp' => ['name' => $this->rpName(), 'id' => $rp->id],
            'user' => ['id' => Base64Url::encode($userHandle), 'name' => $userName, 'displayName' => $displayName],
            'challenge' => Base64Url::encode($challenge),
            'pubKeyCredParams' => $this->algorithms(),
            'timeout' => Defaults::PASSKEY_TIMEOUT_SECONDS * 1000,
            'authenticatorSelection' => [
                'residentKey' => 'required',
                'requireResidentKey' => true,
                'userVerification' => 'required',
            ],
            'attestation' => 'none',
            'excludeCredentials' => $this->descriptors($excludeCredentialIds),
        ];
    }

    public function requestOptions(RelyingParty $rp, array $allowCredentialIds, string $challenge): array
    {
        return [
            'challenge' => Base64Url::encode($challenge),
            'rpId' => $rp->id,
            'timeout' => Defaults::PASSKEY_TIMEOUT_SECONDS * 1000,
            'userVerification' => 'required',
            'allowCredentials' => $this->descriptors($allowCredentialIds),
        ];
    }

    public function verifyRegistration(RelyingParty $rp, string $clientDataJson, string $attestationObject, string $challenge): PasskeyRegistration
    {
        $this->assertClientData($rp, $clientDataJson, self::TYPE_CREATE);
        $library = $this->library($rp);
        // UV required, UP required, no root check (attestation none), no SafetyNet CTS check.
        $data = LibraryCall::run(static fn (): \stdClass => $library->processCreate(
            $clientDataJson,
            $attestationObject,
            $challenge,
            true,
            true,
            false,
            false
        ));
        $credentialId = (string) $data->credentialId;
        if ($credentialId === '' || strlen($credentialId) > PasskeyAssertion::CREDENTIAL_ID_MAX_BYTES) {
            throw PasskeyException::malformed();
        }

        return new PasskeyRegistration(
            $credentialId,
            (string) $data->credentialPublicKey,
            is_int($data->signatureCounter) ? $data->signatureCounter : 0,
            $this->aaguid($data->AAGUID),
        );
    }

    public function verifyAssertion(RelyingParty $rp, PasskeyAssertion $a, string $publicKey, string $challenge): int
    {
        $this->assertClientData($rp, $a->clientDataJson, self::TYPE_GET);
        $library = $this->library($rp);
        // No previous counter: the counter rule is ours (PasskeyAuthenticator). UV required, UP required.
        LibraryCall::run(static fn (): bool => $library->processGet(
            $a->clientDataJson,
            $a->authenticatorData,
            $a->signature,
            $publicKey,
            $challenge,
            null,
            true,
            true
        ));

        return $library->getSignatureCounter() ?? 0;
    }

    /**
     * Exact origin and ceremony type before the library sees the data.
     */
    private function assertClientData(RelyingParty $rp, string $clientDataJson, string $type): void
    {
        try {
            $clientData = json_decode($clientDataJson, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PasskeyException::malformed();
        }
        if (!is_array($clientData) || !is_string($clientData['origin'] ?? null) || !is_string($clientData['challenge'] ?? null)) {
            throw PasskeyException::malformed();
        }
        if ($clientData['origin'] !== $rp->origin || ($clientData['crossOrigin'] ?? false) === true) {
            throw PasskeyException::origin();
        }
        if (($clientData['type'] ?? null) !== $type) {
            throw PasskeyException::signature();
        }
    }

    private function library(RelyingParty $rp): WebAuthn
    {
        try {
            return new WebAuthn($this->rpName(), $rp->id, null, true);
        } catch (WebAuthnException) {
            throw PasskeyException::unavailable();
        }
    }

    private function rpName(): string
    {
        $name = $this->settings->getShopName();

        return $name !== '' ? $name : Defaults::TOTP_ISSUER;
    }

    /**
     * @return list<array{type: string, alg: int}> ES256 first; EdDSA only where the library can verify it
     */
    private function algorithms(): array
    {
        $algorithms = [self::ALG_ES256];
        if (function_exists('sodium_crypto_sign_verify_detached') || in_array('ed25519', openssl_get_curve_names() ?: [], true)) {
            $algorithms[] = self::ALG_EDDSA;
        }
        $algorithms[] = self::ALG_RS256;

        return array_map(static fn (int $alg): array => ['type' => 'public-key', 'alg' => $alg], $algorithms);
    }

    /**
     * @param list<string> $credentialIds
     *
     * @return list<array{type: string, id: string}>
     */
    private function descriptors(array $credentialIds): array
    {
        return array_map(
            static fn (string $id): array => ['type' => 'public-key', 'id' => Base64Url::encode($id)],
            array_values($credentialIds)
        );
    }

    private function aaguid(mixed $aaguid): ?string
    {
        if (!is_string($aaguid) || strlen($aaguid) !== 16 || $aaguid === str_repeat("\x00", 16)) {
            return null;
        }

        return bin2hex($aaguid);
    }
}
