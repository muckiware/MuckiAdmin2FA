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
namespace MuckiAdmin2FA\Email;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * Sends and verifies the e-mail code of a challenge. The callers pass a challenge they have already resolved and
 * that is not consumed; this service does not check that again. The code is stored only as hash, a new code replaces
 * the previous one, and it never outlives its challenge.
 */
final readonly class EmailCodeService
{
    public function __construct(
        private ChallengeStorage $challenges,
        private SendLimiter $limiter,
        private EmailCodeHasher $hasher,
        private CodeMailer $mailer,
        private UserDirectory $users,
        private AuditLogger $audit,
        private Clock $clock,
    ) {
    }

    public function send(Challenge $challenge): SendOutcome
    {
        $hint = $this->hint($challenge->userId);
        $permit = $this->limiter->reserve($challenge->id, $challenge->userId);
        if (!$permit->allowed) {
            $this->audit->log(AuditEvent::EmailCodeThrottled, $this->fields($challenge));

            return new SendOutcome(SendOutcome::THROTTLED, $permit->retryAfterSeconds, $hint);
        }

        try {
            $result = $this->storeAndMail($challenge);
        } catch (\Throwable $e) {
            $this->limiter->release($challenge->id, $challenge->userId);

            throw $e;
        }
        if ($result !== CodeMailResult::Sent) {
            // A failed resend deliberately also invalidates the previous code.
            $this->challenges->clearEmailCode($challenge->id);
            $this->limiter->release($challenge->id, $challenge->userId);

            return new SendOutcome(SendOutcome::FAILED, $this->resendIn($challenge), $hint);
        }
        $this->audit->log(AuditEvent::EmailCodeSent, $this->fields($challenge));

        return new SendOutcome(SendOutcome::SENT, $this->resendIn($challenge), $hint);
    }

    public function verify(Challenge $challenge, string $code): bool
    {
        $code = trim($code);
        if (preg_match('/^\d{' . Defaults::EMAIL_CODE_DIGITS . '}$/D', $code) !== 1) {
            return false;
        }

        return $this->challenges->consumeEmailCode(
            $challenge->id,
            $this->hasher->hash($challenge->id, $code),
            $this->clock->now()
        );
    }

    /**
     * Masked current address of the user, null without one.
     */
    public function hint(string $userId): ?string
    {
        $email = $this->users->find($userId)?->email;
        if ($email === null || trim($email) === '') {
            return null;
        }

        return EmailAddress::mask($email);
    }

    private function storeAndMail(Challenge $challenge): CodeMailResult
    {
        $now = $this->clock->now();
        $expiresAt = min($now->modify('+' . Defaults::EMAIL_CODE_TTL_SECONDS . ' seconds'), $challenge->expiresAt);
        $code = $this->hasher->generate();
        $this->challenges->storeEmailCode($challenge->id, $this->hasher->hash($challenge->id, $code), $expiresAt);
        $minutes = (int) ceil(max(0, $expiresAt->getTimestamp() - $now->getTimestamp()) / 60);

        return $this->mailer->send($challenge->userId, $code, $minutes);
    }

    private function resendIn(Challenge $challenge): int
    {
        return $this->limiter->resendIn($challenge->id, $challenge->userId);
    }

    /**
     * @return array{user: string, purpose: string}
     */
    private function fields(Challenge $challenge): array
    {
        return ['user' => $challenge->userId, 'purpose' => $challenge->purpose];
    }
}
