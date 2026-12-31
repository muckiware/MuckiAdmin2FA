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

use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Management\UserInfo;

/**
 * In-memory UserDirectory.
 */
final class InMemoryUserDirectory implements UserDirectory
{
    /** @var array<string, UserInfo> */
    public array $users = [];

    public function add(UserInfo $user): void
    {
        $this->users[$user->id] = $user;
    }

    public function find(string $userId): ?UserInfo
    {
        return $this->users[$userId] ?? null;
    }

    public function findByUsername(string $username): ?UserInfo
    {
        foreach ($this->users as $user) {
            if ($user->username === $username) {
                return $user;
            }
        }

        return null;
    }

    public function all(): array
    {
        return array_values($this->users);
    }
}
