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
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Crypto\SecretDecryptionException;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Enrolment\EnrolmentNotification;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Policy\Requirement;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\Totp\QrCodeRenderer;
use MuckiAdmin2FA\Totp\TotpService;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Management of second factors: self-service, setup during the forced login, administration by others.
 * Secrets, codes and tokens are never logged.
 *
 * @phpstan-type Setup array{methodId: string, secret: string, uri: string, svg: string}
 * @phpstan-type LastEnrolment array{at: ?string, via: ?string, ip: ?string}
 */
final readonly class TwoFactorManager
{
    public const ACTOR_CLI = 'cli';

    public function __construct(
        private MethodStorage $methods,
        private RecoveryCodeService $recovery,
        private TrustedDeviceService $devices,
        private ChallengeStorage $challengeStorage,
        private ChallengeService $challenges,
        private UserStateStorage $states,
        private RequirementEvaluator $evaluator,
        private Settings $settings,
        private SecretEncryptor $encryptor,
        private TotpService $totp,
        private QrCodeRenderer $qrCode,
        private UserDirectory $users,
        private AuditLogger $audit,
        private Clock $clock,
        private EnrolmentNotification $enrolmentNotification,
        private UsableMethods $usableMethods,
        private SetupMethodOffer $setupOffer,
    ) {
    }

    /**
     * Never starts the grace period (RequirementEvaluator::peek).
     *
     * The enrolment audit per method is the user's own data (IP and path); the user agent is not exposed here.
     *
     * @return array{policy: string, configured: bool, methods: list<array{id: string, type: string, name: ?string, lastUsedAt: ?string, confirmedAt: ?string, confirmedVia: ?string, confirmedIp: ?string}>, recoveryRemaining: int, inGrace: bool, graceEndsAt: ?string, setupRequired: bool, exempt: bool}
     */
    public function status(string $userId): array
    {
        $confirmed = $this->methods->listConfirmed($userId);
        $state = $this->states->get($userId);
        $requirement = $this->evaluator->peek($userId);
        $policy = $this->settings->getPolicy();
        $trackedGrace = $policy === Policy::Required && $confirmed === [] && !$state->exempt && $state->graceStartedAt !== null;

        return [
            'policy' => $policy->value,
            'configured' => $confirmed !== [],
            'methods' => array_map(static fn (MethodRecord $m): array => [
                'id' => $m->id,
                'type' => $m->type,
                'name' => $m->name,
                'lastUsedAt' => $m->lastUsedAt?->format(\DATE_ATOM),
                'confirmedAt' => $m->confirmedAt?->format(\DATE_ATOM),
                'confirmedVia' => $m->confirmedVia,
                'confirmedIp' => $m->confirmedIp,
            ], $confirmed),
            'recoveryRemaining' => $this->recovery->remaining($userId),
            'inGrace' => $policy === Policy::Required && $requirement === Requirement::GraceHint,
            'graceEndsAt' => $trackedGrace && $state->graceStartedAt !== null
                ? $state->graceStartedAt->modify('+' . $this->settings->getGracePeriodDays() . ' days')->format(\DATE_ATOM)
                : null,
            'setupRequired' => $requirement === Requirement::SetupRequired,
            'exempt' => $state->exempt,
        ];
    }

    /**
     * @param list<string> $userIds
     * @param bool $withEnrolment adds lastEnrolment (IP of other users: only for callers with the reset privilege)
     *
     * @return array<string, array{configured: bool, exempt: bool, inGrace: bool, lastEnrolment?: LastEnrolment|null}>
     */
    public function usersStatus(array $userIds, bool $withEnrolment = false): array
    {
        $out = [];
        foreach ($userIds as $userId) {
            $status = $this->status($userId);
            $out[$userId] = ['configured' => $status['configured'], 'exempt' => $status['exempt'], 'inGrace' => $status['inGrace']];
            if ($withEnrolment) {
                $out[$userId]['lastEnrolment'] = $this->lastEnrolment($userId);
            }
        }

        return $out;
    }

    /**
     * @return LastEnrolment|null the most recently confirmed method
     */
    private function lastEnrolment(string $userId): ?array
    {
        $last = null;
        foreach ($this->methods->listConfirmed($userId) as $method) {
            if ($last === null || $method->confirmedAt > $last->confirmedAt) {
                $last = $method;
            }
        }

        return $last === null ? null : [
            'at' => $last->confirmedAt?->format(\DATE_ATOM),
            'via' => $last->confirmedVia,
            'ip' => $last->confirmedIp,
        ];
    }

    /**
     * @param string|null $name optional display name of the method; trimmed, control characters removed,
     *                          cut to Defaults::METHOD_NAME_MAX_LENGTH, empty means none
     *
     * @return Setup
     */
    public function startTotpSetup(string $userId, string $label, ?string $name = null): array
    {
        $this->removeStalePendingMethods($userId);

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
     *
     * @return Setup
     */
    public function startChallengeSetup(Challenge $challenge): array
    {
        $user = $this->users->find($challenge->userId);
        if ($user === null) {
            throw ManagementException::notFound();
        }

        $pending = $this->pendingSetup($challenge, $user->label());
        if ($pending !== null) {
            return $pending;
        }

        $setup = $this->startTotpSetup($challenge->userId, $user->label());
        $this->replacePendingMethod($challenge, $setup['methodId']);

        return $setup;
    }

    /**
     * E-mail setup during the forced login: the challenge is the permission, so only if the operator rule offers
     * e-mail (SetupMethodOffer; FactorVerifier relies on it). A refused call creates nothing. Reuses the challenge's
     * pending e-mail method while it is still bound to the current address; otherwise (none, TOTP, address changed) a
     * new one is created and attached, and the replaced unconfirmed one is deleted (at most one pending row per
     * challenge, also while the send is throttled). The code mail is sent by the caller.
     *
     * @return string id of the pending e-mail method
     */
    public function startChallengeEmailSetup(Challenge $challenge): string
    {
        if ($challenge->purpose !== Defaults::PURPOSE_SETUP || !$this->setupOffer->offers(MethodType::Email)) {
            throw ManagementException::invalidInput('E-mail cannot be set up with this challenge.');
        }
        $email = $this->users->find($challenge->userId)?->email;
        if ($email === null || trim($email) === '') {
            throw ManagementException::invalidInput('E-mail cannot be set up with this challenge.');
        }
        $pending = $challenge->pendingMethodId === null
            ? null
            : $this->methods->find($challenge->userId, $challenge->pendingMethodId);
        if ($pending !== null && $pending->type === MethodType::Email->value && $pending->confirmedAt === null
            && $this->usableMethods->isUsable($pending, $email)) {
            return $pending->id;
        }

        $this->removeStalePendingMethods($challenge->userId);
        $id = Uuid::randomHex();
        $now = $this->clock->now();
        $secret = $this->usableMethods->binding($email);
        $this->methods->insert(
            new MethodRecord($id, $challenge->userId, MethodType::Email->value, null, $secret, null, null, null, $now)
        );
        $this->replacePendingMethod($challenge, $id);

        return $id;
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

        $first = $this->methods->listConfirmed($userId) === [];
        if (!$this->methods->confirm($methodId, $context)) {
            // A parallel request confirmed it first.
            throw ManagementException::notFound();
        }
        $this->audit->log(AuditEvent::MethodAdded, ['user' => $userId, 'method' => $method->type]);
        $codes = $first ? $this->recovery->regenerate($userId) : [];
        $this->enrolmentNotification->notify($userId, $methodId);

        return $codes;
    }

    /**
     * Removing the last confirmed method is allowed even under policy "required": the next login then forces a setup.
     */
    public function removeMethod(string $userId, string $methodId): void
    {
        $method = $this->methods->find($userId, $methodId);
        if ($method === null) {
            throw ManagementException::notFound();
        }

        $this->methods->delete($userId, $methodId);
        if ($this->methods->listConfirmed($userId) === []) {
            $this->recovery->deleteAll($userId);
            $this->devices->revokeAll($userId);
        }
        $this->audit->log(AuditEvent::MethodRemoved, ['user' => $userId, 'method' => $method->type]);
    }

    /**
     * @return list<string>
     */
    public function regenerateRecoveryCodes(string $userId): array
    {
        if ($this->methods->listConfirmed($userId) === []) {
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
     * Attaches $methodId and deletes the challenge's previous pending method if it is still unconfirmed. Conditional
     * DELETE: a method a parallel mucki_2fa grant has just confirmed is never removed.
     */
    private function replacePendingMethod(Challenge $challenge, string $methodId): void
    {
        $this->challenges->attachPendingMethod($challenge, $methodId);
        if ($challenge->pendingMethodId !== null && $challenge->pendingMethodId !== $methodId) {
            $this->methods->deleteUnconfirmed($challenge->userId, $challenge->pendingMethodId);
        }
    }

    private function removeStalePendingMethods(string $userId): void
    {
        $this->methods->deleteUnconfirmedForUserOlderThan(
            $userId,
            $this->clock->now()->modify('-' . Defaults::PENDING_METHOD_MAX_AGE_DAYS . ' days')
        );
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
