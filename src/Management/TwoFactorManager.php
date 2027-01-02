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
namespace MuckiAdmin2FA\Management;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Crypto\SecretDecryptionException;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Totp\QrCodeRenderer;
use MuckiAdmin2FA\Totp\TotpService;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Management of second factors: TOTP setup (profile and forced login), removal, recovery codes, devices,
 * administration by others. Status: StatusReport; e-mail setup: EmailEnrolment. Secrets, codes and tokens are never
 * logged.
 *
 * @phpstan-type Setup array{methodId: string, secret: string, uri: string, svg: string}
 */
final readonly class TwoFactorManager
{
    public const ACTOR_CLI = 'cli';

    public function __construct(
        private MethodStorage $methods,
        private RecoveryCodeService $recovery,
        private TrustedDeviceService $devices,
        private ChallengeStorage $challengeStorage,
        private UserStateStorage $states,
        private SecretEncryptor $encryptor,
        private TotpService $totp,
        private QrCodeRenderer $qrCode,
        private UserDirectory $users,
        private AuditLogger $audit,
        private Clock $clock,
        private EnrolmentGate $gate,
        private PendingMethods $pending,
        private MethodConfirmation $confirmation,
        private UsableMethods $usableMethods,
        private SetupMethodOffer $setupOffer,
    ) {
    }

    /**
     * Profile setup: only if the operator gate allows TOTP (enabledMethods).
     *
     * @param string|null $name optional display name of the method; trimmed, control characters removed,
     *                          cut to Defaults::METHOD_NAME_MAX_LENGTH, empty means none
     *
     * @throws ManagementException 403 if TOTP is not enabled
     *
     * @return Setup
     */
    public function startTotpSetup(string $userId, string $label, ?string $name = null): array
    {
        $this->gate->assertCanEnrol($userId, MethodType::Totp);

        return $this->createTotpSetup($userId, $label, $name);
    }

    /**
     * @return Setup
     */
    private function createTotpSetup(string $userId, string $label, ?string $name): array
    {
        $this->pending->removeStale($userId);

        $secret = $this->totp->generateSecret();
        $id = Uuid::randomHex();
        $this->methods->insert(new MethodRecord(
            $id,
            $userId,
            MethodType::Totp->value,
            self::normaliseName($name),
            $this->encryptor->encrypt($secret),
            null,
            null,
            null,
            $this->clock->now()
        ));

        return $this->describe($id, $secret, $label);
    }

    private static function normaliseName(?string $name): ?string
    {
        $clean = trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', '', (string) $name));
        if ($clean === '') {
            return null;
        }

        return mb_substr($clean, 0, Defaults::METHOD_NAME_MAX_LENGTH);
    }

    /**
     * TOTP setup during the forced login: the challenge is the permission. Returns the challenge's pending TOTP method
     * again; a different pending method (e-mail, undecryptable) is replaced and deleted if unconfirmed. So the
     * unauthenticated routes cannot be used to create rows in a loop: at most one pending row per challenge.
     * Only if the operator rule offers TOTP (SetupMethodOffer, same as the e-mail route); a refused call creates
     * nothing.
     *
     * @throws ManagementException 400 if TOTP is not offered, 404 unknown user
     *
     * @return Setup
     */
    public function startChallengeSetup(Challenge $challenge): array
    {
        if (!$this->setupOffer->offers(MethodType::Totp)) {
            throw ManagementException::invalidInput('TOTP cannot be set up with this challenge.');
        }
        $user = $this->users->find($challenge->userId);
        if ($user === null) {
            throw ManagementException::notFound();
        }

        $pending = $this->pendingSetup($challenge, $user->label());
        if ($pending !== null) {
            return $pending;
        }

        // The forced setup keeps its own rule (SetupMethodOffer, checked above): no profile gate here.
        $setup = $this->createTotpSetup($challenge->userId, $user->label(), null);
        $this->pending->replace($challenge, $setup['methodId']);

        return $setup;
    }

    /**
     * The enrolment audit ($context) is stored in the same conditional UPDATE as confirmed_at; afterwards the user
     * is notified (audit log + mail, never throws).
     *
     * @return list<string>|null recovery codes if this was the first method, [] for further ones, null for a wrong code
     */
    public function confirmTotpSetup(string $userId, string $methodId, string $code, EnrolmentContext $context): ?array
    {
        $method = $this->methods->find($userId, $methodId);
        if ($method === null || $method->confirmedAt !== null || $method->type !== MethodType::Totp->value) {
            throw ManagementException::notFound();
        }
        if (!$this->codeMatches($method, $code)) {
            return null;
        }

        return $this->confirmation->confirm($method, $context);
    }

    /**
     * Removing the last configured method is allowed even under policy "required": the next login then forces a setup.
     * "Configured" as for the login (R26): usable methods plus undecryptable e-mail methods; an e-mail method whose
     * address changed does not count, so removing the last other method also wipes recovery codes and devices.
     */
    public function removeMethod(string $userId, string $methodId): void
    {
        $method = $this->methods->find($userId, $methodId);
        if ($method === null) {
            throw ManagementException::notFound();
        }

        $this->methods->delete($userId, $methodId);
        if ($this->usableMethods->configured($userId) === []) {
            $this->recovery->deleteAll($userId);
            $this->devices->revokeAll($userId);
        }
        $this->audit->log(AuditEvent::MethodRemoved, ['user' => $userId, 'method' => $method->type]);
    }

    /**
     * Requires a configured method (R26, see removeMethod()).
     *
     * @return list<string>
     */
    public function regenerateRecoveryCodes(string $userId): array
    {
        if ($this->usableMethods->configured($userId) === []) {
            throw ManagementException::noMethod();
        }
        $codes = $this->recovery->regenerate($userId);
        $this->audit->log(AuditEvent::RecoveryCodesRegenerated, ['user' => $userId]);

        return $codes;
    }

    /**
     * Never exposes the token hash.
     *
     * @return list<array{id: string, name: ?string, createdAt: string, lastUsedAt: ?string, expiresAt: string}>
     */
    public function listDevices(string $userId): array
    {
        return array_map(static fn ($d): array => [
            'id' => $d->id,
            'name' => $d->userAgent,
            'createdAt' => $d->createdAt->format(\DATE_ATOM),
            'lastUsedAt' => $d->lastUsedAt?->format(\DATE_ATOM),
            'expiresAt' => $d->expiresAt->format(\DATE_ATOM),
        ], $this->devices->list($userId));
    }

    public function revokeDevice(string $userId, string $deviceId): void
    {
        foreach ($this->devices->list($userId) as $device) {
            if ($device->id === $deviceId) {
                $this->devices->revoke($userId, $deviceId);
                $this->audit->log(AuditEvent::DeviceRevoked, ['user' => $userId]);

                return;
            }
        }

        throw ManagementException::notFound();
    }

    /**
     * Removes methods (also pending ones), recovery codes, devices and open challenges and lifts the login lockout.
     * grace_started_at stays,
     * so that a reset never opens a new period in which the password alone suffices.
     *
     * @param string $actor hex id of the acting user, or "cli"
     */
    public function reset(string $targetUserId, string $actor): void
    {
        $this->methods->deleteAllForUser($targetUserId);
        $this->recovery->deleteAll($targetUserId);
        $this->devices->revokeAll($targetUserId);
        $this->challengeStorage->deleteOpenForUser($targetUserId);
        // Emergency exit: a locked out user must be able to log in again after the reset.
        $this->states->resetFailures($targetUserId);
        $this->audit->log(AuditEvent::Reset, ['user' => $targetUserId, 'actor' => $actor]);
    }

    public function setExempt(string $targetUserId, bool $exempt, string $actorUserId): void
    {
        $this->states->setExempt($targetUserId, $exempt, $actorUserId, $this->clock->now());
        $this->audit->log(AuditEvent::ExemptChanged, [
            'user' => $targetUserId,
            'by' => $actorUserId,
            'exempt' => $exempt ? '1' : '0',
        ]);
    }

    /**
     * Rules for reset and exempt: not on yourself, target must exist, only an administrator may change an administrator.
     *
     * @throws ManagementException
     */
    public function authorizeAdministration(string $targetUserId, string $actorUserId): void
    {
        if ($targetUserId === $actorUserId) {
            throw ManagementException::selfForbidden();
        }
        $target = $this->users->find($targetUserId);
        if ($target === null) {
            throw ManagementException::notFound();
        }
        if ($target->admin && $this->users->find($actorUserId)?->admin !== true) {
            throw ManagementException::adminTargetForbidden();
        }
    }

    /**
     * @return Setup|null
     */
    private function pendingSetup(Challenge $challenge, string $label): ?array
    {
        if ($challenge->pendingMethodId === null) {
            return null;
        }
        $method = $this->methods->find($challenge->userId, $challenge->pendingMethodId);
        if ($method === null || $method->confirmedAt !== null || $method->type !== MethodType::Totp->value) {
            return null;
        }
        $secret = $this->decrypt($method);

        return $secret === null ? null : $this->describe($method->id, $secret, $label);
    }

    /**
     * @return Setup
     */
    private function describe(string $methodId, string $secret, string $label): array
    {
        $uri = $this->totp->provisioningUri($secret, $label, Defaults::TOTP_ISSUER);

        return ['methodId' => $methodId, 'secret' => $secret, 'uri' => $uri, 'svg' => $this->qrCode->svg($uri)];
    }

    private function codeMatches(MethodRecord $method, string $code): bool
    {
        $secret = $this->decrypt($method);
        if ($secret === null) {
            return false;
        }
        $step = $this->totp->verify($secret, $code, $method->lastUsedStep, $this->clock->now());

        return $step !== null && $this->methods->markUsed($method->id, $step);
    }

    private function decrypt(MethodRecord $method): ?string
    {
        try {
            return $this->encryptor->decrypt($method->secret);
        } catch (SecretDecryptionException) {
            $this->audit->log(AuditEvent::SecretUndecryptable, ['user' => $method->userId, 'method' => $method->type]);

            return null;
        }
    }
}
