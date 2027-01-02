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

use MuckiAdmin2FA\Persistence\UsedTicketStorage;

/**
 * In-memory UsedTicketStorage: purges expired rows, then refuses duplicates.
 */
final class InMemoryUsedTicketStorage implements UsedTicketStorage
{
    /** @var array<string, \DateTimeImmutable> ticket hash => expiry */
    public array $rows = [];

    public function consume(string $ticketHash, \DateTimeImmutable $expiresAt, \DateTimeImmutable $now): bool
    {
        $this->rows = array_filter($this->rows, static fn (\DateTimeImmutable $e): bool => $e >= $now);
        if (isset($this->rows[$ticketHash])) {
            return false;
        }
        $this->rows[$ticketHash] = $expiresAt;

        return true;
    }
}
