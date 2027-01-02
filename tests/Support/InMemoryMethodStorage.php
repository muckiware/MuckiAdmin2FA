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

use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * In-memory MethodStorage mirroring the conditional SQL semantics of markUsed() and confirm().
 */
final class InMemoryMethodStorage implements MethodStorage
{
    /** @var array<string, MethodRecord> keyed by id */
    public array $rows = [];

    /** Simulates a parallel request that confirms the method right before our conditional UPDATE. */
    public bool $loseNextConfirm = false;

    /** Simulates a parallel grant that confirms the method right before our conditional DELETE. */
    public bool $confirmRightBeforeNextDeleteUnconfirmed = false;

    /** @param list<MethodRecord> $records */
    public function __construct(array $records = [], private readonly ?Clock $clock = null)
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

    public function listUnconfirmed(string $userId): array
    {
        return array_values(array_filter(
            $this->rows,
            static fn (MethodRecord $r): bool => $r->userId === $userId && $r->confirmedAt === null
        ));
    }

    public function find(string $userId, string $methodId): ?MethodRecord
    {
        $r = $this->rows[$methodId] ?? null;

        return $r !== null && $r->userId === $userId ? $r : null;
    }

    public function confirm(string $methodId, EnrolmentContext $context): bool
    {
        if ($this->loseNextConfirm && isset($this->rows[$methodId])) {
            $this->loseNextConfirm = false;
            $this->replace($methodId, ['confirmedAt' => new \DateTimeImmutable('now', new \DateTimeZone('UTC')), 'confirmedVia' => 'parallel']);
        }
        if (!isset($this->rows[$methodId]) || $this->rows[$methodId]->confirmedAt !== null) {
            return false;
        }
        $this->replace($methodId, [
            'confirmedAt' => $this->clock?->now() ?? new \DateTimeImmutable('now', new \DateTimeZone('UTC')),
            'confirmedIp' => $context->ip,
            'confirmedUserAgent' => $context->userAgent,
            'confirmedVia' => $context->via,
        ]);

        return true;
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

    public function deleteUnconfirmed(string $userId, string $methodId): bool
    {
        $row = $this->rows[$methodId] ?? null;
        if ($row !== null && $this->confirmRightBeforeNextDeleteUnconfirmed) {
            $this->confirmRightBeforeNextDeleteUnconfirmed = false;
            $this->replace($methodId, ['confirmedAt' => new \DateTimeImmutable('now', new \DateTimeZone('UTC'))]);
            $row = $this->rows[$methodId];
        }
        if ($row === null || $row->userId !== $userId || $row->confirmedAt !== null) {
            return false;
        }
        unset($this->rows[$methodId]);

        return true;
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

    public function rename(string $userId, string $methodId, string $name): void
    {
        if ($this->find($userId, $methodId) !== null) {
            $this->replace($methodId, ['name' => $name]);
        }
    }

    public function clearPendingSecret(string $methodId, string $secret): bool
    {
        $row = $this->rows[$methodId] ?? null;
        if ($secret === '' || $row === null || $row->confirmedAt !== null || $row->secret !== $secret) {
            return false;
        }
        $this->replace($methodId, ['secret' => '']);

        return true;
    }

    public function markUsedAt(string $methodId, \DateTimeImmutable $at): void
    {
        if (isset($this->rows[$methodId])) {
            $this->replace($methodId, ['lastUsedAt' => $at]);
        }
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
            $v['confirmedIp'],
            $v['confirmedUserAgent'],
            $v['confirmedVia'],
        );
    }
}
