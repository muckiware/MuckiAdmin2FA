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

use MuckiAdmin2FA\Service\Clock;

/**
 * Clock whose time can be moved by the test.
 */
final class MutableClock extends Clock
{
    public function __construct(public \DateTimeImmutable $current)
    {
    }

    public function now(): \DateTimeImmutable
    {
        return $this->current;
    }
}
