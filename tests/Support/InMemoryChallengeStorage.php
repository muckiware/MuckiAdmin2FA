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
        );
    }
}
