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
namespace MuckiAdmin2FA\Management;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Reads the administration users straight from the user table.
 */
final readonly class DbalUserDirectory implements UserDirectory
{
    private const SELECT = 'SELECT LOWER(HEX(`id`)) AS id, `username`, `email`, `admin` FROM `user`';

    public function __construct(private Connection $connection)
    {
    }

    public function find(string $userId): ?UserInfo
    {
        if (preg_match('/^[0-9a-f]{32}$/', $userId) !== 1) {
            return null;
        }
        $row = $this->connection->fetchAssociative(self::SELECT . ' WHERE `id` = :id', ['id' => Uuid::fromHexToBytes($userId)]);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByUsername(string $username): ?UserInfo
    {
        $row = $this->connection->fetchAssociative(self::SELECT . ' WHERE `username` = :username', ['username' => $username]);

        return $row === false ? null : $this->hydrate($row);
    }

    public function all(): array
    {
        $rows = $this->connection->fetchAllAssociative(self::SELECT . ' ORDER BY `username`');

        return array_values(array_map($this->hydrate(...), $rows));
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): UserInfo
    {
        return new UserInfo(
            (string) $row['id'],
            (string) $row['username'],
            $row['email'] === null ? null : (string) $row['email'],
            (bool) $row['admin'],
        );
    }
}
