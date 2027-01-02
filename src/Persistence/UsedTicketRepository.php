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

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use MuckiAdmin2FA\Migration\Migration1798974000Passkey as Schema;

/**
 * DBAL access to the used passkey tickets.
 */
final class UsedTicketRepository implements UsedTicketStorage
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function consume(string $ticketHash, \DateTimeImmutable $expiresAt, \DateTimeImmutable $now): bool
    {
        $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_TICKET . '` WHERE `expires_at` < :now',
            ['now' => Time::toDb($now)]
        );

        try {
            $this->connection->insert(Schema::TABLE_TICKET, [
                'ticket_hash' => $ticketHash,
                'expires_at' => Time::toDb($expiresAt),
            ]);
        } catch (UniqueConstraintViolationException) {
            return false;
        }

        return true;
    }
}
