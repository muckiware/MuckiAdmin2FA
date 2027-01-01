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

use MuckiAdmin2FA\Persistence\TrustedDeviceRecord;
use MuckiAdmin2FA\Persistence\TrustedDeviceStorage;

/**
 * In-memory TrustedDeviceStorage that counts its accesses.
 */
final class InMemoryTrustedDeviceStorage implements TrustedDeviceStorage
{
    /** @var list<TrustedDeviceRecord> */
    public array $rows = [];
    public int $calls = 0;

    public function insert(TrustedDeviceRecord $d): void
    {
        ++$this->calls;
        $this->rows[] = $d;
    }

    public function findValid(string $userId, string $tokenHash, \DateTimeImmutable $now): ?TrustedDeviceRecord
    {
        ++$this->calls;
        foreach ($this->rows as $r) {
            if ($r->userId === $userId && $r->tokenHash === $tokenHash && $r->expiresAt > $now) {
                return $r;
            }
        }

        return null;
    }

    public function markUsed(string $userId, string $id, \DateTimeImmutable $now): void
    {
        ++$this->calls;
        foreach ($this->rows as $i => $r) {
            if ($r->userId === $userId && $r->id === $id) {
                $this->rows[$i] = new TrustedDeviceRecord($r->id, $r->userId, $r->tokenHash, $r->userAgent, $r->expiresAt, $now, $r->createdAt);
            }
        }
    }

    public function listForUser(string $userId): array
    {
        ++$this->calls;

        return array_values(array_filter($this->rows, static fn (TrustedDeviceRecord $r): bool => $r->userId === $userId));
    }

    public function delete(string $userId, string $id): void
    {
        ++$this->calls;
        $this->rows = array_values(array_filter(
            $this->rows,
            static fn (TrustedDeviceRecord $r): bool => !($r->userId === $userId && $r->id === $id)
        ));
    }

    public function deleteAllForUser(string $userId): void
    {
        ++$this->calls;
        $this->rows = array_values(array_filter($this->rows, static fn (TrustedDeviceRecord $r): bool => $r->userId !== $userId));
    }
}
