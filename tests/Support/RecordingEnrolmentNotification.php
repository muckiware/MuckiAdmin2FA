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

use MuckiAdmin2FA\Enrolment\EnrolmentNotification;

/**
 * Records notify() calls as [userId, methodId].
 */
final class RecordingEnrolmentNotification implements EnrolmentNotification
{
    /** @var list<array{string, string}> */
    public array $calls = [];

    public function notify(string $userId, string $methodId): void
    {
        $this->calls[] = [$userId, $methodId];
    }
}
