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
 * Conversion of timestamps between DateTimeImmutable and the UTC DATETIME(3) format of the tables.
 *
 * @internal
 */
final class Time
{
    public const FORMAT = 'Y-m-d H:i:s.v';

    private function __construct()
    {
    }

    public static function toDb(\DateTimeImmutable $time): string
    {
        return $time->setTimezone(new \DateTimeZone('UTC'))->format(self::FORMAT);
    }

    public static function toDbOrNull(?\DateTimeImmutable $time): ?string
    {
        return $time === null ? null : self::toDb($time);
    }

    public static function fromDb(string $value): \DateTimeImmutable
    {
        return new \DateTimeImmutable($value, new \DateTimeZone('UTC'));
    }

    public static function fromDbOrNull(mixed $value): ?\DateTimeImmutable
    {
        return is_string($value) ? self::fromDb($value) : null;
    }
}
