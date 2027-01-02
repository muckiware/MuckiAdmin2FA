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
namespace MuckiAdmin2FA\Persistence;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables as Schema;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the login and setup challenges.
 */
final class ChallengeRepository implements ChallengeStorage
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
    ) {
    }

    public function insert(ChallengeRecord $c): void
    {
        $this->connection->insert(Schema::TABLE_CHALLENGE, [
            'id' => Uuid::fromHexToBytes($c->id),
            'token_hash' => $c->tokenHash,
            'user_id' => Uuid::fromHexToBytes($c->userId),
            'client_id' => $c->clientId,
            'scopes' => json_encode($c->scopes, JSON_THROW_ON_ERROR),
            'purpose' => $c->purpose,
            'pending_method_id' => $c->pendingMethodId === null ? null : Uuid::fromHexToBytes($c->pendingMethodId),
            'attempts' => $c->attempts,
            'expires_at' => Time::toDb($c->expiresAt),
            'consumed_at' => Time::toDbOrNull($c->consumedAt),
            'created_at' => Time::toDb($c->createdAt),
        ]);
    }

    public function findByTokenHash(string $hash): ?ChallengeRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_CHALLENGE . '` WHERE `token_hash` = :hash',
            ['hash' => $hash]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function findById(string $id): ?ChallengeRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_CHALLENGE . '` WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($id)]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    /**
     * Single conditional UPDATE: the attempt limit holds under concurrency.
     */
    public function reserveAttempt(string $id, int $max): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `attempts` = `attempts` + 1'
            . ' WHERE `id` = :id AND `attempts` < :max AND `consumed_at` IS NULL',
            ['id' => Uuid::fromHexToBytes($id), 'max' => $max]
        );

        return $affected === 1;
    }

    public function markConsumed(string $id): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `consumed_at` = :now WHERE `id` = :id AND `consumed_at` IS NULL',
            ['now' => Time::toDb($this->clock->now()), 'id' => Uuid::fromHexToBytes($id)]
        );

        return $affected === 1;
    }

    public function setPendingMethod(string $id, string $methodId): void
    {
        $this->connection->update(
            Schema::TABLE_CHALLENGE,
            ['pending_method_id' => Uuid::fromHexToBytes($methodId)],
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    public function deleteOpenForUser(string $userId): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_CHALLENGE . '` WHERE `user_id` = :userId AND `consumed_at` IS NULL',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function reserveEmailSend(string $id, \DateTimeImmutable $now, int $minGapSeconds, int $maxSends): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `email_send_count` = `email_send_count` + 1, `email_last_sent_at` = :now'
            . ' WHERE `id` = :id AND `consumed_at` IS NULL AND `email_send_count` < :max'
            . ' AND (`email_last_sent_at` IS NULL OR `email_last_sent_at` <= :gapLimit)',
            [
                'now' => Time::toDb($now),
                'id' => Uuid::fromHexToBytes($id),
                'max' => $maxSends,
                'gapLimit' => Time::toDb($now->modify('-' . $minGapSeconds . ' seconds')),
            ]
        );

        return $affected === 1;
    }

    public function storeEmailCode(string $id, string $hash, \DateTimeImmutable $expiresAt): void
    {
        $this->connection->update(
            Schema::TABLE_CHALLENGE,
            ['email_code_hash' => $hash, 'email_code_expires_at' => Time::toDb($expiresAt)],
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    public function clearEmailCode(string $id): void
    {
        $this->connection->update(
            Schema::TABLE_CHALLENGE,
            ['email_code_hash' => null, 'email_code_expires_at' => null],
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    /**
     * Single conditional UPDATE: of two parallel requests with the right code only one wins.
     * The hash is compared by the database (an equality on an already hashed, random value).
     */
    public function consumeEmailCode(string $id, string $hash, \DateTimeImmutable $now): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `email_code_hash` = NULL, `email_code_expires_at` = NULL'
            . ' WHERE `id` = :id AND `email_code_hash` = :hash AND `email_code_expires_at` > :now',
            ['id' => Uuid::fromHexToBytes($id), 'hash' => $hash, 'now' => Time::toDb($now)]
        );

        return $affected === 1;
    }

    public function releaseEmailSend(string $id): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `email_send_count` = GREATEST(`email_send_count` - 1, 0) WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    public function undoEmailReservation(string $id, ?\DateTimeImmutable $previousLastSentAt): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `email_send_count` = GREATEST(`email_send_count` - 1, 0),'
            . ' `email_last_sent_at` = :previous WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($id), 'previous' => Time::toDbOrNull($previousLastSentAt)]
        );
    }

    public function findOpenByPendingMethod(string $userId, string $methodId): ?ChallengeRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_CHALLENGE . '`'
            . ' WHERE `user_id` = :userId AND `pending_method_id` = :methodId AND `consumed_at` IS NULL'
            . ' ORDER BY `created_at` DESC LIMIT 1',
            ['userId' => Uuid::fromHexToBytes($userId), 'methodId' => Uuid::fromHexToBytes($methodId)]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function setWebauthnChallenge(string $id, string $challenge): void
    {
        $this->connection->update(
            Schema::TABLE_CHALLENGE,
            ['webauthn_challenge' => $challenge],
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): ChallengeRecord
    {
        /** @var list<string> $scopes */
        $scopes = json_decode((string) $row['scopes'], true, 512, JSON_THROW_ON_ERROR);

        return new ChallengeRecord(
            Uuid::fromBytesToHex((string) $row['id']),
            (string) $row['token_hash'],
            Uuid::fromBytesToHex((string) $row['user_id']),
            (string) $row['client_id'],
            $scopes,
            (string) $row['purpose'],
            $row['pending_method_id'] === null ? null : Uuid::fromBytesToHex((string) $row['pending_method_id']),
            (int) $row['attempts'],
            Time::fromDb((string) $row['expires_at']),
            Time::fromDbOrNull($row['consumed_at']),
            Time::fromDb((string) $row['created_at']),
            $row['email_code_hash'] === null ? null : (string) $row['email_code_hash'],
            Time::fromDbOrNull($row['email_code_expires_at']),
            (int) $row['email_send_count'],
            Time::fromDbOrNull($row['email_last_sent_at']),
            $row['webauthn_challenge'] === null ? null : (string) $row['webauthn_challenge'],
        );
    }
}
