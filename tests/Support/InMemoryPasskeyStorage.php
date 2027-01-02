<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyStorage;

/**
 * In-memory PasskeyStorage mirroring the unique key and the conditional usage update.
 */
final class InMemoryPasskeyStorage implements PasskeyStorage
{
    /** @var array<string, PasskeyRecord> keyed by method id */
    public array $rows = [];

    /** Simulates a conditional UPDATE that affects no row (parallel use, or MySQL reporting an unchanged row). */
    public bool $failNextUpdate = false;

    /** With failNextUpdate: the row was deleted by a parallel request (method removed). */
    public bool $deleteOnFailedUpdate = false;

    public function insert(PasskeyRecord $p): void
    {
        if ($this->findByCredential($p->credentialId, $p->rpId) !== null) {
            throw new \RuntimeException('Duplicate credential for rp id');
        }
        $this->rows[$p->methodId] = $p;
    }

    public function findByCredential(string $credentialId, string $rpId): ?PasskeyRecord
    {
        foreach ($this->rows as $r) {
            if ($r->credentialId === $credentialId && $r->rpId === $rpId) {
                return $r;
            }
        }

        return null;
    }

    public function listForUser(string $userId): array
    {
        return array_values(array_filter(
            $this->rows,
            static fn (PasskeyRecord $r): bool => $r->userId === $userId
        ));
    }

    public function find(string $methodId): ?PasskeyRecord
    {
        return $this->rows[$methodId] ?? null;
    }

    public function updateUsage(string $methodId, int $previousCount, int $newCount, \DateTimeImmutable $at): bool
    {
        if ($this->failNextUpdate) {
            $this->failNextUpdate = false;
            if ($this->deleteOnFailedUpdate) {
                unset($this->rows[$methodId]);
            }

            return false;
        }
        $r = $this->rows[$methodId] ?? null;
        if ($r === null || $r->signCount !== $previousCount) {
            return false;
        }
        $this->rows[$methodId] = new PasskeyRecord(
            $r->methodId,
            $r->userId,
            $r->credentialId,
            $r->publicKey,
            $r->rpId,
            $newCount,
            $r->aaguid,
            $r->transports,
            $r->createdAt,
            $at,
        );

        return true;
    }
}
