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
namespace MuckiAdmin2FA\Management;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\PasskeyRegistration;
use MuckiAdmin2FA\Passkey\PasskeyVerifier;
use MuckiAdmin2FA\Passkey\RelyingParty;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyStorage;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Passkey registration in the profile (spec §3.7): only over HTTPS (the relying party is the request host), behind
 * the operator gate (start and confirm), at most Defaults::PASSKEY_MAX_PER_USER passkeys. The registration challenge
 * lives base64url encoded in the pending method row's secret (at most one pending passkey row per user, valid for
 * Defaults::PASSKEY_PENDING_TTL_SECONDS from created_at) and is consumed by a conditional UPDATE before the passkey is
 * stored; a confirmed passkey has an empty secret. Never logs challenges, client data, attestation or credential ids.
 */
final readonly class PasskeyEnrolment
{
    private const CHALLENGE_BYTES = 32;
    private const MAX_TRANSPORTS = 8;
    private const TRANSPORT_MAX_LENGTH = 32;

    public function __construct(
        private MethodStorage $methods,
        private PasskeyStorage $passkeys,
        private PasskeyVerifier $verifier,
        private RelyingPartyResolver $relyingParty,
        private EnrolmentGate $gate,
        private PendingMethods $pending,
        private MethodConfirmation $confirmation,
        private UserDirectory $users,
        private Clock $clock,
    ) {
    }

    /**
     * Replaces an older pending passkey registration of the user.
     *
     * @throws ManagementException 400 no HTTPS / limit reached, 403 gate, 404 unknown user
     *
     * @return array{id: string, publicKey: array<string, mixed>}
     */
    public function start(string $userId): array
    {
        $rp = $this->requireRelyingParty();
        $this->assertCanAdd($userId);
        $user = $this->users->find($userId) ?? throw ManagementException::notFound();
        $this->pending->removeStale($userId);
        $this->removePendingPasskeys($userId);
        $challenge = random_bytes(self::CHALLENGE_BYTES);
        $id = $this->insertPending($userId, $challenge);
        $options = $this->verifier->creationOptions(
            $rp,
            Uuid::fromHexToBytes($userId),
            $user->username,
            $user->label(),
            $this->credentialIdsFor($userId, $rp),
            $challenge
        );

        return ['id' => $id, 'publicKey' => $options];
    }

    /**
     * @param array<string, mixed> $input name, client_data_json, attestation_object (base64url), transports (optional)
     *
     * @throws ManagementException 400 no HTTPS / expired or unknown setup / bad name / limit / not accepted, 403 gate
     *
     * @return array{recoveryCodes: list<string>} recovery codes if this is the first usable method, else []
     */
    public function confirm(string $userId, string $methodId, array $input, EnrolmentContext $context): array
    {
        $rp = $this->requireRelyingParty();
        $this->assertCanAdd($userId);
        $method = $this->openPendingMethod($userId, $methodId);
        $name = self::validName($input['name'] ?? null);
        $registration = $this->verify($rp, $input, (string) Base64Url::decode($method->secret));
        if (!$this->methods->clearPendingSecret($method->id, $method->secret)) {
            // A parallel confirm consumed the challenge first.
            throw ManagementException::invalidInput('The setup has expired, start it again.');
        }
        // Named before the confirmation, so the enrolment mail and audit see the name.
        $this->methods->rename($userId, $method->id, $name);
        $this->passkeys->insert($this->record($method, $rp, $registration, $input['transports'] ?? null));

        return ['recoveryCodes' => $this->confirmation->confirm($method, $context)];
    }

    /**
     * @throws ManagementException 404 unknown or not a confirmed passkey of the user, 400 bad name
     */
    public function rename(string $userId, string $methodId, string $name): void
    {
        $method = $this->methods->find($userId, $methodId);
        if ($method === null || $method->confirmedAt === null || $method->type !== MethodType::Passkey->value) {
            throw ManagementException::notFound();
        }
        $this->methods->rename($userId, $methodId, self::validName($name));
    }

    /**
     * The profile may offer "add passkey": gate, HTTPS and below the limit.
     */
    public function setupAllowed(string $userId): bool
    {
        return $this->relyingParty->current() !== null
            && $this->gate->allows($userId, MethodType::Passkey)
            && $this->confirmedCount($userId) < Defaults::PASSKEY_MAX_PER_USER;
    }

    private function requireRelyingParty(): RelyingParty
    {
        return $this->relyingParty->current() ?? throw ManagementException::passkeyUnavailable();
    }

    /**
     * @throws ManagementException 403 gate, 400 limit
     */
    private function assertCanAdd(string $userId): void
    {
        $this->gate->assertCanEnrol($userId, MethodType::Passkey);
        if ($this->confirmedCount($userId) >= Defaults::PASSKEY_MAX_PER_USER) {
            throw ManagementException::passkeyLimit(Defaults::PASSKEY_MAX_PER_USER);
        }
    }

    /**
     * Confirmed passkeys of all hosts.
     */
    private function confirmedCount(string $userId): int
    {
        $count = 0;
        foreach ($this->methods->listConfirmed($userId) as $method) {
            $count += $method->type === MethodType::Passkey->value ? 1 : 0;
        }

        return $count;
    }

    private function insertPending(string $userId, string $challenge): string
    {
        $id = Uuid::randomHex();
        $this->methods->insert(new MethodRecord(
            $id,
            $userId,
            MethodType::Passkey->value,
            null,
            Base64Url::encode($challenge),
            null,
            null,
            null,
            $this->clock->now()
        ));

        return $id;
    }

    private function removePendingPasskeys(string $userId): void
    {
        foreach ($this->methods->listUnconfirmed($userId) as $method) {
            if ($method->type === MethodType::Passkey->value) {
                $this->methods->deleteUnconfirmed($userId, $method->id);
            }
        }
    }

    /**
     * @return list<string> raw credential ids of the user's passkeys for this relying party
     */
    private function credentialIdsFor(string $userId, RelyingParty $rp): array
    {
        $ids = [];
        foreach ($this->passkeys->listForUser($userId) as $passkey) {
            if ($passkey->rpId === $rp->id) {
                $ids[] = $passkey->credentialId;
            }
        }

        return $ids;
    }

    /**
     * @throws ManagementException 400 unknown, confirmed, consumed or expired registration
     */
    private function openPendingMethod(string $userId, string $methodId): MethodRecord
    {
        $method = $this->methods->find($userId, $methodId);
        $oldest = $this->clock->now()->modify('-' . Defaults::PASSKEY_PENDING_TTL_SECONDS . ' seconds');
        if ($method === null || $method->type !== MethodType::Passkey->value || $method->confirmedAt !== null
            || $method->secret === '' || $method->createdAt < $oldest) {
            throw ManagementException::invalidInput('The setup has expired, start it again.');
        }

        return $method;
    }

    /**
     * Control characters removed, trimmed, 1 to Defaults::METHOD_NAME_MAX_LENGTH characters.
     *
     * @throws ManagementException 400
     */
    private static function validName(mixed $name): string
    {
        $clean = is_string($name) ? trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', '', $name)) : '';
        if ($clean === '' || mb_strlen($clean) > Defaults::METHOD_NAME_MAX_LENGTH) {
            throw ManagementException::invalidInput(
                sprintf('The name must have 1 to %d characters.', Defaults::METHOD_NAME_MAX_LENGTH)
            );
        }

        return $clean;
    }

    /**
     * @param array<string, mixed> $input
     *
     * @throws ManagementException 400 undecodable input, rejected attestation or a credential already registered here
     */
    private function verify(RelyingParty $rp, array $input, string $challenge): PasskeyRegistration
    {
        $clientData = is_string($input['client_data_json'] ?? null) ? Base64Url::decode($input['client_data_json']) : null;
        $attestation = is_string($input['attestation_object'] ?? null) ? Base64Url::decode($input['attestation_object']) : null;
        if ($clientData === null || $clientData === '' || $attestation === null || $attestation === '' || $challenge === '') {
            throw ManagementException::passkeyInvalid();
        }
        try {
            $registration = $this->verifier->verifyRegistration($rp, $clientData, $attestation, $challenge);
        } catch (PasskeyException) {
            throw ManagementException::passkeyInvalid();
        }
        if ($this->passkeys->findByCredential($registration->credentialId, $rp->id) !== null) {
            throw ManagementException::passkeyInvalid();
        }

        return $registration;
    }

    private function record(MethodRecord $method, RelyingParty $rp, PasskeyRegistration $r, mixed $transports): PasskeyRecord
    {
        return new PasskeyRecord(
            $method->id,
            $method->userId,
            $r->credentialId,
            $r->publicKey,
            $rp->id,
            $r->signCount,
            $r->aaguid,
            self::transports($transports),
            $this->clock->now()
        );
    }

    /**
     * @return list<string> string entries only, each at most 32 characters, at most 8
     */
    private static function transports(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }
        $kept = array_filter(
            $value,
            static fn (mixed $t): bool => is_string($t) && $t !== '' && strlen($t) <= self::TRANSPORT_MAX_LENGTH
        );

        return array_slice(array_values($kept), 0, self::MAX_TRANSPORTS);
    }
}
