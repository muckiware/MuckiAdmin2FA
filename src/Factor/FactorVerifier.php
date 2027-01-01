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
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Totp\TotpService;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Checks the second factor (TOTP or recovery code) against a resolved challenge.
 *
 * It neither consumes the challenge nor resets the lockout on success: the mucki_2fa grant does that
 * (TwoFactorCompletion) right before the tokens are issued.
 */
final readonly class FactorVerifier
{
    private const METHOD_RECOVERY = 'recovery';

    public function __construct(
        private ChallengeService $challenges,
        private MethodStorage $methods,
        private SecretEncryptor $encryptor,
        private TotpService $totp,
        private RecoveryCodeService $recovery,
        private LoginLockout $lockout,
        private AuditLogger $audit,
        private Clock $clock,
        private RequestStack $requestStack = new RequestStack(),
    ) {
    }

    public function verify(Challenge $c, string $method, string $code): FactorResult
    {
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
        return in_array($method, [MethodType::Totp->value, self::METHOD_RECOVERY], true) ? $method : 'unknown';
    }

    private function matches(Challenge $c, string $method, string $code): bool
    {
        if ($method === MethodType::Totp->value) {
            return $c->purpose === Defaults::PURPOSE_SETUP
                ? $this->matchesPending($c, $code)
                : $this->matchesAnyConfirmed($c->userId, $code);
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
        foreach ($this->methods->listConfirmed($userId) as $record) {
            if ($record->type === MethodType::Totp->value && $this->matchesTotp($record, $code)) {
                return true;
            }
        }

        return false;
    }

    private function matchesPending(Challenge $c, string $code): bool
    {
        if ($c->pendingMethodId === null) {
            return false;
        }
        $record = $this->methods->find($c->userId, $c->pendingMethodId);
        if ($record === null || $record->confirmedAt !== null || $record->type !== MethodType::Totp->value) {
            return false;
        }
        if (!$this->matchesTotp($record, $code)) {
            return false;
        }

        // Conditional UPDATE: losing a parallel confirmation counts as a mismatch. The audit columns (IP, user
        // agent, via) are written in the same statement.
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
