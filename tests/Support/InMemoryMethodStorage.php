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

use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;

/**
 * In-memory MethodStorage mirroring the conditional SQL semantics of markUsed().
 */
final class InMemoryMethodStorage implements MethodStorage
{
    /** @var array<string, MethodRecord> keyed by id */
    public array $rows = [];

    /** @param list<MethodRecord> $records */
    public function __construct(array $records = [])
    {
        foreach ($records as $r) {
            $this->rows[$r->id] = $r;
        }
    }

    public function listConfirmed(string $userId): array
    {
        return array_values(array_filter(
            $this->rows,
            static fn (MethodRecord $r): bool => $r->userId === $userId && $r->confirmedAt !== null
        ));
    }

    public function find(string $userId, string $methodId): ?MethodRecord
    {
        $r = $this->rows[$methodId] ?? null;

        return $r !== null && $r->userId === $userId ? $r : null;
    }

    public function confirm(string $methodId): void
    {
        $this->replace($methodId, ['confirmedAt' => new \DateTimeImmutable('now', new \DateTimeZone('UTC'))]);
    }

    public function insert(MethodRecord $m): void
    {
        $this->rows[$m->id] = $m;
    }

    public function delete(string $userId, string $methodId): void
    {
        if (($this->rows[$methodId]->userId ?? null) === $userId) {
            unset($this->rows[$methodId]);
        }
    }

    public function deleteAllForUser(string $userId): void
    {
        $this->rows = array_filter($this->rows, static fn (MethodRecord $r): bool => $r->userId !== $userId);
    }

    public function deleteUnconfirmedForUserOlderThan(string $userId, \DateTimeImmutable $t): void
    {
        $this->rows = array_filter(
            $this->rows,
            static fn (MethodRecord $r): bool => !($r->userId === $userId && $r->confirmedAt === null && $r->createdAt < $t)
        );
    }

    public function markUsed(string $methodId, int $step): bool
    {
        $last = $this->rows[$methodId]->lastUsedStep;
        if ($last !== null && $last >= $step) {
            return false;
        }
        $this->replace($methodId, ['lastUsedStep' => $step]);

        return true;
    }

    /**
     * @param array<string, mixed> $changes
     */
    private function replace(string $id, array $changes): void
    {
        $v = array_merge(get_object_vars($this->rows[$id]), $changes);
        $this->rows[$id] = new MethodRecord(
            $v['id'],
            $v['userId'],
            $v['type'],
            $v['name'],
            $v['secret'],
            $v['confirmedAt'],
            $v['lastUsedStep'],
            $v['lastUsedAt'],
            $v['createdAt'],
        );
    }
}
