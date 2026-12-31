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

/**
 * Read access to the administration users (seam for unit tests).
 */
interface UserDirectory
{
    public function find(string $userId): ?UserInfo;

    public function findByUsername(string $username): ?UserInfo;

    /**
     * @return list<UserInfo> ordered by username
     */
    public function all(): array;
}
