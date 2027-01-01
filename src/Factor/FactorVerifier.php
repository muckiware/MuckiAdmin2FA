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
namespace MuckiAdmin2FA\Factor;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Crypto\SecretDecryptionException;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Totp\TotpService;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Checks the second factor (TOTP, e-mail code or recovery code) against a resolved challenge. Only methods that are
 * usable right now count (an e-mail method whose address changed is not).
 *
 * It neither consumes the challenge nor resets the lockout on success: the mucki_2fa grant does that
 * (TwoFactorCompletion) right before the tokens are issued.
 */
final readonly class FactorVerifier
{
    private const METHOD_RECOVERY = 'recovery';
    private const VERIFIABLE_PURPOSES = [Defaults::PURPOSE_LOGIN, Defaults::PURPOSE_SETUP];

    public function __construct(
        private ChallengeService $challenges,
        private MethodStorage $methods,
        private SecretEncryptor $encryptor,
        private TotpService $totp,
        private RecoveryCodeService $recovery,
        private LoginLockout $lockout,
        private AuditLogger $audit,
        private Clock $clock,
        private UsableMethods $usableMethods,
        private EmailCodeService $emailCodes,
        private UserDirectory $users,
        private RequestStack $requestStack = new RequestStack(),
    ) {
    }

    public function verify(Challenge $c, string $method, string $code): FactorResult
    {
        // Defense in depth (the grant checks too): only login and setup challenges are verified here; anything else
        // (e.g. a profile challenge) is refused before an attempt is reserved or any factor is touched.
        if (!in_array($c->purpose, self::VERIFIABLE_PURPOSES, true)) {
            return FactorResult::Invalid;
        }
        if ($this->lockout->isLocked($c->userId)) {
            return FactorResult::Locked;
        }

        try {
            $this->challenges->reserveAttempt($c);
        } catch (ChallengeException) {
            return FactorResult::Invalid;
        }

        if ($this->matches($c, $method, $code)) {
            return FactorResult::Ok;
        }

        if ($this->lockout->registerFailure($c->userId)) {
            $this->audit->log(AuditEvent::UserLockedOut, ['user' => $c->userId]);
        }
        $this->audit->log(AuditEvent::FactorFailed, ['user' => $c->userId, 'method' => $this->loggableMethod($method)]);

        return FactorResult::Invalid;
    }

    private function loggableMethod(string $method): string
    {
        $known = [MethodType::Totp->value, MethodType::Email->value, self::METHOD_RECOVERY];

        return in_array($method, $known, true) ? $method : 'unknown';
    }

    private function matches(Challenge $c, string $method, string $code): bool
    {
        if ($method === MethodType::Totp->value) {
            return $c->purpose === Defaults::PURPOSE_SETUP
                ? $this->matchesPending($c, $code)
                : $this->matchesAnyConfirmed($c->userId, $code);
        }
        if ($method === MethodType::Email->value) {
            return $this->matchesEmail($c, $code);
        }
        if ($method === self::METHOD_RECOVERY && $c->purpose !== Defaults::PURPOSE_SETUP) {
            return $this->matchesRecovery($c->userId, $code);
        }

        return false;
    }

    private function matchesRecovery(string $userId, string $code): bool
    {
        if (!$this->recovery->consume($userId, $code)) {
            return false;
        }
        $this->audit->log(AuditEvent::RecoveryCodeUsed, ['user' => $userId]);

        return true;
    }

    private function matchesAnyConfirmed(string $userId, string $code): bool
    {
        foreach ($this->usableMethods->list($userId) as $record) {
            if ($record->type === MethodType::Totp->value && $this->matchesTotp($record, $code)) {
                return true;
            }
        }

        return false;
    }

    private function matchesPending(Challenge $c, string $code): bool
    {
        $record = $this->pendingMethod($c, MethodType::Totp);

        return $record !== null && $this->matchesTotp($record, $code) && $this->confirm($record);
    }

    /**
     * Login: only with a usable e-mail method. Setup: the pending e-mail method must still match the user's current
     * address. The code itself is single use (EmailCodeService); the attempt was reserved by verify().
     */
    private function matchesEmail(Challenge $c, string $code): bool
    {
        if ($c->purpose === Defaults::PURPOSE_SETUP) {
            $record = $this->pendingMethod($c, MethodType::Email);
            if ($record === null || !$this->usableMethods->isUsable($record, $this->users->find($c->userId)?->email)) {
                return false;
            }

            return $this->emailCodes->verify($c, $code) && $this->confirm($record);
        }

        return $c->purpose === Defaults::PURPOSE_LOGIN
            && $this->hasUsableEmailMethod($c->userId)
            && $this->emailCodes->verify($c, $code);
    }

    private function hasUsableEmailMethod(string $userId): bool
    {
        foreach ($this->usableMethods->list($userId) as $record) {
            if ($record->type === MethodType::Email->value) {
                return true;
            }
        }

        return false;
    }

    /**
     * The challenge's own, still unconfirmed method of the given type.
     */
    private function pendingMethod(Challenge $c, MethodType $type): ?MethodRecord
    {
        if ($c->pendingMethodId === null) {
            return null;
        }
        $record = $this->methods->find($c->userId, $c->pendingMethodId);
        if ($record === null || $record->confirmedAt !== null || $record->type !== $type->value) {
            return null;
        }

        return $record;
    }

    /**
     * Conditional UPDATE: losing a parallel confirmation counts as a mismatch. The audit columns (IP, user agent,
     * via) are written in the same statement.
     */
    private function confirm(MethodRecord $record): bool
    {
        return $this->methods->confirm(
            $record->id,
            EnrolmentContext::fromRequest($this->requestStack->getMainRequest(), EnrolmentContext::VIA_LOGIN_SETUP)
        );
    }

    /**
     * Verifies the code and stores the matched step atomically; losing the replay race counts as a mismatch.
     */
    private function matchesTotp(MethodRecord $record, string $code): bool
    {
        try {
            $secret = $this->encryptor->decrypt($record->secret);
        } catch (SecretDecryptionException) {
            $this->audit->log(AuditEvent::SecretUndecryptable, ['user' => $record->userId, 'method' => MethodType::Totp->value]);

            return false;
        }

        $step = $this->totp->verify($secret, $code, $record->lastUsedStep, $this->clock->now());

        return $step !== null && $this->methods->markUsed($record->id, $step);
    }
}
