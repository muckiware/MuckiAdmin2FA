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
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\SendOutcome;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Setup of the e-mail method: in the profile (operator gate EnrolmentGate, code on a "profile" challenge that only
 * the confirm route verifies) and during the forced login (SetupMethodOffer, the setup challenge is the permission,
 * verified by the mucki_2fa grant). The method stores the encrypted fingerprint of the address it was confirmed for.
 * Never logs code, code hash or address.
 */
final readonly class EmailEnrolment
{
    private const CLIENT_ID = 'administration';

    public function __construct(
        private MethodStorage $methods,
        private ChallengeService $challenges,
        private ChallengeStorage $challengeStorage,
        private EmailCodeService $emailCodes,
        private UsableMethods $usableMethods,
        private UserDirectory $users,
        private EnrolmentGate $gate,
        private SetupMethodOffer $setupOffer,
        private PendingMethods $pending,
        private MethodConfirmation $confirmation,
        private AuditLogger $audit,
        private Clock $clock,
    ) {
    }

    /**
     * Profile start: refuses while a usable e-mail method exists; creates the pending method, a profile challenge
     * (TTL of a code) and sends the code. Only after a successful send the user's previous e-mail methods (pending
     * ones, or the one made unusable by an address change) are removed, so at most one pending e-mail row remains
     * and a throttled or failed start leaves nothing behind and keeps a running setup intact.
     *
     * @throws ManagementException 403 gate, 400 no address / already set up, 429 throttled, 503 not sent
     *
     * @return array{methodId: string, emailHint: string, resendIn: int}
     */
    public function startEmailSetup(string $userId): array
    {
        $this->gate->assertCanEnrol($userId, MethodType::Email);
        $email = $this->currentEmail($userId);
        if ($email === null) {
            throw ManagementException::invalidInput('The user has no e-mail address.');
        }
        $previous = $this->previousEmailMethods($userId, $email);
        $this->pending->removeStale($userId);
        $id = $this->insertPendingMethod($userId, $email);
        $challenge = $this->issueProfileChallenge($userId, $id);
        try {
            $outcome = $this->sendCode($challenge);
        } catch (ManagementException $e) {
            $this->discard($challenge, $id);

            throw $e;
        }
        $this->removePrevious($userId, $previous);

        return ['methodId' => $id, 'emailHint' => (string) $outcome->emailHint, 'resendIn' => $outcome->resendIn];
    }

    /**
     * @throws ManagementException 403 gate, 404 unknown method, 400 setup expired (start again), 429, 503
     *
     * @return array{resendIn: int}
     */
    public function resendEmailSetup(string $userId, string $methodId): array
    {
        $this->gate->assertCanEnrol($userId, MethodType::Email);
        $challenge = $this->openProfileChallenge($this->pendingEmailMethod($userId, $methodId));
        if ($challenge === null) {
            throw ManagementException::invalidInput('The setup has expired, start it again.');
        }

        return ['resendIn' => $this->sendCode($challenge)->resendIn];
    }

    /**
     * Same contract as TwoFactorManager::confirmTotpSetup. One attempt of the profile challenge is reserved before
     * the code is checked (5 per challenge); an exhausted, expired or consumed challenge, or an address changed since
     * the start, is treated like a wrong code. If meanwhile another e-mail method was confirmed (parallel setup), the
     * pending one is deleted and the call refused (400), so a user never ends up with two e-mail methods.
     *
     * @throws ManagementException 403 gate, 404 unknown/confirmed method or lost confirm race, 400 already set up
     *
     * @return list<string>|null recovery codes if this was the first method, [] for further ones, null for a wrong code
     */
    public function confirmEmailSetup(string $userId, string $methodId, string $code, EnrolmentContext $context): ?array
    {
        $this->gate->assertCanEnrol($userId, MethodType::Email);
        $method = $this->pendingEmailMethod($userId, $methodId);
        $challenge = $this->openProfileChallenge($method);
        if ($challenge === null || !$this->codeMatches($challenge, $code)) {
            return null;
        }
        if ($this->hasUsableEmailMethod($userId)) {
            // A parallel setup was confirmed first: at most one e-mail method per user.
            $this->methods->deleteUnconfirmed($userId, $method->id);

            throw ManagementException::invalidInput('E-mail is already set up.');
        }

        return $this->confirmation->confirm($method, $context);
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
        $email = $this->currentEmail($challenge->userId);
        if ($email === null) {
            throw ManagementException::invalidInput('E-mail cannot be set up with this challenge.');
        }
        $pending = $challenge->pendingMethodId === null
            ? null
            : $this->methods->find($challenge->userId, $challenge->pendingMethodId);
        if ($pending !== null && $pending->type === MethodType::Email->value && $pending->confirmedAt === null
            && $this->usableMethods->isUsable($pending, $email)) {
            return $pending->id;
        }

        $this->pending->removeStale($challenge->userId);
        $id = $this->insertPendingMethod($challenge->userId, $email);
        $this->pending->replace($challenge, $id);

        return $id;
    }

    /**
     * Sends a code for the challenge and maps the outcome: throttled → 429 (retry_after), failed → 503. A storage
     * error is logged with user id and exception class only.
     *
     * @throws ManagementException
     */
    public function sendCode(Challenge $challenge): SendOutcome
    {
        try {
            $outcome = $this->emailCodes->send($challenge);
        } catch (\Throwable $e) {
            $this->audit->log(AuditEvent::EmailCodeFailed, ['user' => $challenge->userId, 'reason' => $e::class]);

            throw ManagementException::emailFailed();
        }

        return match ($outcome->status) {
            SendOutcome::SENT => $outcome,
            SendOutcome::THROTTLED => throw ManagementException::emailThrottled($outcome->resendIn),
            default => throw ManagementException::emailFailed(),
        };
    }

    private function currentEmail(string $userId): ?string
    {
        $email = $this->users->find($userId)?->email;

        return $email === null || trim($email) === '' ? null : $email;
    }

    private function insertPendingMethod(string $userId, string $email): string
    {
        $id = Uuid::randomHex();
        $secret = $this->usableMethods->binding($email);
        $now = $this->clock->now();
        $this->methods->insert(
            new MethodRecord($id, $userId, MethodType::Email->value, null, $secret, null, null, null, $now)
        );

        return $id;
    }

    /**
     * @throws ManagementException 400 if a usable e-mail method exists (at most one per user)
     *
     * @return list<MethodRecord> the user's unusable confirmed and all pending e-mail methods
     */
    private function previousEmailMethods(string $userId, string $email): array
    {
        $previous = [];
        foreach ($this->methods->listConfirmed($userId) as $method) {
            if ($method->type !== MethodType::Email->value) {
                continue;
            }
            if ($this->usableMethods->isUsable($method, $email)) {
                throw ManagementException::invalidInput('E-mail is already set up.');
            }
            $previous[] = $method;
        }
        foreach ($this->methods->listUnconfirmed($userId) as $method) {
            if ($method->type === MethodType::Email->value) {
                $previous[] = $method;
            }
        }

        return $previous;
    }

    /**
     * @param list<MethodRecord> $previous
     */
    private function removePrevious(string $userId, array $previous): void
    {
        foreach ($previous as $method) {
            if ($method->confirmedAt !== null) {
                $this->methods->delete($userId, $method->id);
                $this->audit->log(AuditEvent::MethodRemoved, ['user' => $userId, 'method' => $method->type]);

                continue;
            }
            $this->removePending($userId, $method->id);
        }
    }

    /**
     * Removes a pending e-mail method of an earlier profile setup (its challenge is closed) or an orphan; keeps the
     * pending method of an open forced setup at login, so a parallel login is not broken.
     */
    private function removePending(string $userId, string $methodId): void
    {
        $open = $this->challengeStorage->findOpenByPendingMethod($userId, $methodId);
        if ($open !== null && $open->purpose !== Defaults::PURPOSE_PROFILE && $open->expiresAt > $this->clock->now()) {
            return;
        }
        if ($open !== null && $open->purpose === Defaults::PURPOSE_PROFILE) {
            $this->challengeStorage->markConsumed($open->id);
        }
        $this->methods->deleteUnconfirmed($userId, $methodId);
    }

    private function hasUsableEmailMethod(string $userId): bool
    {
        foreach ($this->usableMethods->list($userId) as $method) {
            if ($method->type === MethodType::Email->value) {
                return true;
            }
        }

        return false;
    }

    private function issueProfileChallenge(string $userId, string $methodId): Challenge
    {
        $issued = $this->challenges->issue(
            $userId,
            self::CLIENT_ID,
            [],
            Defaults::PURPOSE_PROFILE,
            Defaults::EMAIL_CODE_TTL_SECONDS
        );
        $challenge = $this->challenges->resolve($issued->token, self::CLIENT_ID);
        $this->challenges->attachPendingMethod($challenge, $methodId);

        return $challenge;
    }

    private function discard(Challenge $challenge, string $methodId): void
    {
        $this->challengeStorage->markConsumed($challenge->id);
        $this->methods->deleteUnconfirmed($challenge->userId, $methodId);
    }

    /**
     * @throws ManagementException 404 unknown, confirmed or not an e-mail method
     */
    private function pendingEmailMethod(string $userId, string $methodId): MethodRecord
    {
        $method = $this->methods->find($userId, $methodId);
        if ($method === null || $method->confirmedAt !== null || $method->type !== MethodType::Email->value) {
            throw ManagementException::notFound();
        }

        return $method;
    }

    /**
     * The open profile challenge of the pending method, or null if it is missing, expired, exhausted, or the address
     * changed since the start (the method would be bound to the old one).
     */
    private function openProfileChallenge(MethodRecord $method): ?Challenge
    {
        if (!$this->usableMethods->isUsable($method, $this->currentEmail($method->userId))) {
            return null;
        }
        $row = $this->challengeStorage->findOpenByPendingMethod($method->userId, $method->id);
        if ($row === null || $row->purpose !== Defaults::PURPOSE_PROFILE
            || $row->expiresAt <= $this->clock->now() || $row->attempts >= Defaults::CHALLENGE_MAX_ATTEMPTS) {
            return null;
        }

        return new Challenge(
            $row->id,
            $row->userId,
            $row->clientId,
            $row->scopes,
            $row->purpose,
            $row->pendingMethodId,
            $row->expiresAt
        );
    }

    private function codeMatches(Challenge $challenge, string $code): bool
    {
        try {
            $this->challenges->reserveAttempt($challenge);
            if (!$this->emailCodes->verify($challenge, $code)) {
                return false;
            }
            $this->challenges->consume($challenge);
        } catch (ChallengeException) {
            return false;
        }

        return true;
    }
}
