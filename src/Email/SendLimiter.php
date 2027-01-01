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

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * Reserves code mails on the challenge (gap, max per challenge) and on the user (gap, max per hour).
 */
final readonly class SendLimiter
{
    public function __construct(
        private ChallengeStorage $challenges,
        private UserStateStorage $users,
        private Clock $clock,
    ) {
    }

    /**
     * retryAfterSeconds 0 means "a new login is needed" (or unknown challenge); a user-side refusal without a
     * visible wait (parallel race) answers 1 instead.
     */
    public function reserve(string $challengeId, string $userId): SendPermit
    {
        $now = $this->clock->now();
        $previousLastSentAt = $this->challenges->findById($challengeId)?->emailLastSentAt;
        if (!$this->challenges->reserveEmailSend(
            $challengeId,
            $now,
            Defaults::EMAIL_RESEND_SECONDS,
            Defaults::EMAIL_MAX_SENDS_PER_CHALLENGE
        )) {
            return new SendPermit(false, $this->challengeDenialWait($challengeId, $userId, $now));
        }
        if (!$this->users->reserveEmailSend(
            $userId,
            $now,
            Defaults::EMAIL_RESEND_SECONDS,
            Defaults::EMAIL_MAX_SENDS_PER_HOUR
        )) {
            $this->challenges->undoEmailReservation($challengeId, $previousLastSentAt);

            return new SendPermit(false, max(1, $this->userWait($this->users->get($userId), $now)));
        }

        return new SendPermit(true, 0);
    }

    /**
     * Gives the counters back after a failed send; the 60 s gap stays.
     */
    public function release(string $challengeId, string $userId): void
    {
        $this->challenges->releaseEmailSend($challengeId);
        $this->users->releaseEmailSend($userId);
    }

    /**
     * Seconds until the next mail may be requested (0 = now, or only a new login helps).
     */
    public function resendIn(string $challengeId, string $userId): int
    {
        return $this->challengeDenialWait($challengeId, $userId, $this->clock->now());
    }

    private function challengeDenialWait(string $challengeId, string $userId, \DateTimeImmutable $now): int
    {
        $challenge = $this->challenges->findById($challengeId);
        if ($challenge === null || $challenge->emailSendCount >= Defaults::EMAIL_MAX_SENDS_PER_CHALLENGE) {
            return 0;
        }

        return max(
            $this->gapWait($challenge->emailLastSentAt, $now),
            $this->userWait($this->users->get($userId), $now)
        );
    }

    private function userWait(UserState $state, \DateTimeImmutable $now): int
    {
        $wait = $this->gapWait($state->emailLastSentAt, $now);
        $start = $state->emailWindowStartedAt;
        if ($start === null || $state->emailWindowCount < Defaults::EMAIL_MAX_SENDS_PER_HOUR) {
            return $wait;
        }

        return max($wait, $start->getTimestamp() + Defaults::EMAIL_SEND_WINDOW_SECONDS - $now->getTimestamp());
    }

    private function gapWait(?\DateTimeImmutable $lastSentAt, \DateTimeImmutable $now): int
    {
        if ($lastSentAt === null) {
            return 0;
        }

        return max(0, $lastSentAt->getTimestamp() + Defaults::EMAIL_RESEND_SECONDS - $now->getTimestamp());
    }
}
