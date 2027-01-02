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
namespace MuckiAdmin2FA\Persistence;

/**
 * Single-use registry of passkey tickets (only the hash is stored).
 */
interface UsedTicketStorage
{
    /**
     * Deletes the rows that expired before $now, then records the ticket.
     *
     * @return bool false if the ticket was already consumed (duplicate key)
     */
    public function consume(string $ticketHash, \DateTimeImmutable $expiresAt, \DateTimeImmutable $now): bool;
}
