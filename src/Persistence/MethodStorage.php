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

/**
 * Read contract for second factor methods (seam for unit tests).
 */
interface MethodStorage
{
    /**
     * @return list<MethodRecord> only methods with confirmed_at set
     */
    public function listConfirmed(string $userId): array;
}
