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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Persistence\ChallengeStorage;

/**
 * In-memory ChallengeStorage mirroring the conditional SQL semantics.
 */
final class InMemoryChallengeStorage implements ChallengeStorage
{
    /** Simulates a storage error while the e-mail code is stored (thrown by storeEmailCode()). */
    public ?\Throwable $storeEmailCodeFailure = null;

    /** @var array<string, ChallengeRecord> keyed by id */
    public array $rows = [];

    public function insert(ChallengeRecord $c): void
    {
        $this->rows[$c->id] = $c;
    }

    public function findByTokenHash(string $hash): ?ChallengeRecord
    {
        foreach ($this->rows as $r) {
            if ($r->tokenHash === $hash) {
                return $r;
            }
        }

        return null;
    }

    public function findById(string $id): ?ChallengeRecord
    {
        return $this->rows[$id] ?? null;
    }

    public function reserveAttempt(string $id, int $max): bool
    {
        $r = $this->rows[$id];
        if ($r->consumedAt !== null || $r->attempts >= $max) {
            return false;
        }
        $this->change($id, ['attempts' => $r->attempts + 1]);

        return true;
    }

    public function markConsumed(string $id): bool
    {
        if ($this->rows[$id]->consumedAt !== null) {
            return false;
        }
        $this->change($id, ['consumedAt' => new \DateTimeImmutable('now', new \DateTimeZone('UTC'))]);

        return true;
    }

    public function setPendingMethod(string $id, string $methodId): void
    {
        $this->change($id, ['pendingMethodId' => $methodId]);
    }

    public function deleteOpenForUser(string $userId): void
    {
        $this->rows = array_filter(
            $this->rows,
            static fn (ChallengeRecord $r): bool => !($r->userId === $userId && $r->consumedAt === null)
        );
    }

    public function reserveEmailSend(string $id, \DateTimeImmutable $now, int $minGapSeconds, int $maxSends): bool
    {
        $r = $this->rows[$id] ?? null;
        if ($r === null) {
            return false;
        }
        $gapOk = $r->emailLastSentAt === null || $r->emailLastSentAt <= $now->modify('-' . $minGapSeconds . ' seconds');
        if ($r->consumedAt !== null || $r->emailSendCount >= $maxSends || !$gapOk) {
            return false;
        }
        $this->change($id, ['emailSendCount' => $r->emailSendCount + 1, 'emailLastSentAt' => $now]);

        return true;
    }

    public function storeEmailCode(string $id, string $hash, \DateTimeImmutable $expiresAt): void
    {
        if ($this->storeEmailCodeFailure !== null) {
            throw $this->storeEmailCodeFailure;
        }
        if (isset($this->rows[$id])) {
            $this->change($id, ['emailCodeHash' => $hash, 'emailCodeExpiresAt' => $expiresAt]);
        }
    }

    public function clearEmailCode(string $id): void
    {
        if (isset($this->rows[$id])) {
            $this->change($id, ['emailCodeHash' => null, 'emailCodeExpiresAt' => null]);
        }
    }

    public function consumeEmailCode(string $id, string $hash, \DateTimeImmutable $now): bool
    {
        $r = $this->rows[$id] ?? null;
        if ($r === null || $r->emailCodeHash === null || $r->emailCodeExpiresAt === null || $r->emailCodeExpiresAt <= $now) {
            return false;
        }
        if (!hash_equals($r->emailCodeHash, $hash)) {
            return false;
        }
        $this->clearEmailCode($id);

        return true;
    }

    public function releaseEmailSend(string $id): void
    {
        if (isset($this->rows[$id])) {
            $this->change($id, ['emailSendCount' => max(0, $this->rows[$id]->emailSendCount - 1)]);
        }
    }

    public function undoEmailReservation(string $id, ?\DateTimeImmutable $previousLastSentAt): void
    {
        if (isset($this->rows[$id])) {
            $this->change($id, [
                'emailSendCount' => max(0, $this->rows[$id]->emailSendCount - 1),
                'emailLastSentAt' => $previousLastSentAt,
            ]);
        }
    }

    public function setWebauthnChallenge(string $id, string $challenge): void
    {
        if (isset($this->rows[$id])) {
            $this->change($id, ['webauthnChallenge' => $challenge]);
        }
    }

    public function findOpenByPendingMethod(string $userId, string $methodId): ?ChallengeRecord
    {
        $found = null;
        foreach ($this->rows as $r) {
            if ($r->userId !== $userId || $r->pendingMethodId !== $methodId || $r->consumedAt !== null) {
                continue;
            }
            if ($found === null || $r->createdAt >= $found->createdAt) {
                $found = $r;
            }
        }

        return $found;
    }

    /**
     * @param array<string, mixed> $changes
     */
    private function change(string $id, array $changes): ChallengeRecord
    {
        $v = array_merge(get_object_vars($this->rows[$id]), $changes);

        return $this->rows[$id] = new ChallengeRecord(
            $v['id'],
            $v['tokenHash'],
            $v['userId'],
            $v['clientId'],
            $v['scopes'],
            $v['purpose'],
            $v['pendingMethodId'],
            $v['attempts'],
            $v['expiresAt'],
            $v['consumedAt'],
            $v['createdAt'],
            $v['emailCodeHash'],
            $v['emailCodeExpiresAt'],
            $v['emailSendCount'],
            $v['emailLastSentAt'],
            $v['webauthnChallenge'],
        );
    }
}
