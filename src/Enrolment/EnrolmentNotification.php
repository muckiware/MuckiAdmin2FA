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
namespace MuckiAdmin2FA\Enrolment;

/**
 * Tells the user about a newly confirmed second factor method (audit log line + mail). Never throws.
 */
interface EnrolmentNotification
{
    public function notify(string $userId, string $methodId): void;
}
