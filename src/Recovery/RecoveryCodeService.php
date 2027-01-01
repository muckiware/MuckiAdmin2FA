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
namespace MuckiAdmin2FA\Recovery;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\RecoveryCodeStorage;

/**
 * Generates and consumes single-use recovery codes ("xxxxx-xxxxx"); only hashes are stored.
 */
final class RecoveryCodeService
{
    private const ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
    private const CODE_LENGTH = 10;

    public function __construct(private readonly RecoveryCodeStorage $repository)
    {
    }

    /**
     * @return list<string> plaintext codes, returned only this once
     */
    public function regenerate(string $userId): array
    {
        $codes = [];
        while (count($codes) < Defaults::RECOVERY_CODE_COUNT) {
            $codes[$this->randomCode()] = true;
        }
        $plain = array_map('strval', array_keys($codes));

        $this->repository->replaceAll($userId, array_map(
            static fn (string $code): string => password_hash(str_replace('-', '', $code), PASSWORD_DEFAULT),
            $plain
        ));

        return $plain;
    }

    public function consume(string $userId, string $input): bool
    {
        $normalised = $this->normalise($input);
        if (strlen($normalised) !== self::CODE_LENGTH) {
            return false;
        }

        foreach ($this->repository->listUnused($userId) as $row) {
            if (password_verify($normalised, $row['hash'])) {
                return $this->repository->markUsed($row['id']);
            }
        }

        return false;
    }

    public function deleteAll(string $userId): void
    {
        $this->repository->deleteAllForUser($userId);
    }

    public function remaining(string $userId): int
    {
        return count($this->repository->listUnused($userId));
    }

    private function normalise(string $input): string
    {
        return (string) preg_replace('/[\s-]+/u', '', strtolower($input));
    }

    private function randomCode(): string
    {
        $chars = '';
        $max = strlen(self::ALPHABET) - 1;
        for ($i = 0; $i < self::CODE_LENGTH; ++$i) {
            $chars .= self::ALPHABET[random_int(0, $max)];
        }

        return substr($chars, 0, 5) . '-' . substr($chars, 5);
    }
}
