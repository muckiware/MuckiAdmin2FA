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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Passkey\PasskeyAssertion;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\PasskeyRegistration;
use MuckiAdmin2FA\Passkey\PasskeyVerifier;
use MuckiAdmin2FA\Passkey\RelyingParty;

/**
 * PasskeyVerifier stand-in: returns a configured counter or registration, or throws a configured exception.
 */
final class FakePasskeyVerifier implements PasskeyVerifier
{
    public int $nextCounter = 0;

    public ?PasskeyException $failure = null;

    public ?PasskeyRegistration $registration = null;

    /** @var list<array{rpId: string, credentialId: string, publicKey: string, challenge: string}> */
    public array $assertionCalls = [];

    /** @var list<array{rpId: string, userHandle: string, userName: string, exclude: list<string>, challenge: string}> */
    public array $creationCalls = [];

    /** @var list<array{rpId: string, clientDataJson: string, attestationObject: string, challenge: string}> */
    public array $registrationCalls = [];

    public function creationOptions(
        RelyingParty $rp,
        string $userHandle,
        string $userName,
        string $displayName,
        array $excludeCredentialIds,
        string $challenge,
    ): array {
        $this->creationCalls[] = ['rpId' => $rp->id, 'userHandle' => $userHandle, 'userName' => $userName, 'exclude' => $excludeCredentialIds, 'challenge' => $challenge];

        return ['rp' => ['id' => $rp->id], 'challenge' => $challenge];
    }

    public function requestOptions(RelyingParty $rp, array $allowCredentialIds, string $challenge): array
    {
        return ['rpId' => $rp->id, 'challenge' => $challenge];
    }

    public function verifyRegistration(RelyingParty $rp, string $clientDataJson, string $attestationObject, string $challenge): PasskeyRegistration
    {
        $this->registrationCalls[] = ['rpId' => $rp->id, 'clientDataJson' => $clientDataJson, 'attestationObject' => $attestationObject, 'challenge' => $challenge];
        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this->registration ?? new PasskeyRegistration('cred', 'PEM', 0, null);
    }

    public function verifyAssertion(RelyingParty $rp, PasskeyAssertion $a, string $publicKey, string $challenge): int
    {
        $this->assertionCalls[] = ['rpId' => $rp->id, 'credentialId' => $a->credentialId, 'publicKey' => $publicKey, 'challenge' => $challenge];
        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this->nextCounter;
    }
}
