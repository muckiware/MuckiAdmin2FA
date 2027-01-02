<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\tests\Support;

/**
 * Minimal CBOR encoder (RFC 8949) for test attestations: maps, byte strings, text strings and integers only.
 * Every method returns an encoded item; map() takes pairs of already encoded items, so byte and text strings stay
 * distinct.
 */
final class Cbor
{
    private const MAJOR_UNSIGNED = 0;
    private const MAJOR_NEGATIVE = 1;
    private const MAJOR_BYTES = 2;
    private const MAJOR_TEXT = 3;
    private const MAJOR_MAP = 5;

    private function __construct()
    {
    }

    public static function int(int $value): string
    {
        return $value >= 0 ? self::head(self::MAJOR_UNSIGNED, $value) : self::head(self::MAJOR_NEGATIVE, -1 - $value);
    }

    public static function bytes(string $value): string
    {
        return self::head(self::MAJOR_BYTES, strlen($value)) . $value;
    }

    public static function text(string $value): string
    {
        return self::head(self::MAJOR_TEXT, strlen($value)) . $value;
    }

    /**
     * @param list<array{0: string, 1: string}> $pairs encoded key and encoded value
     */
    public static function map(array $pairs): string
    {
        $out = self::head(self::MAJOR_MAP, count($pairs));
        foreach ($pairs as [$key, $value]) {
            $out .= $key . $value;
        }

        return $out;
    }

    private static function head(int $major, int $length): string
    {
        $type = $major << 5;

        return match (true) {
            $length < 24 => chr($type | $length),
            $length < 0x100 => chr($type | 24) . chr($length),
            $length < 0x10000 => chr($type | 25) . pack('n', $length),
            default => chr($type | 26) . pack('N', $length),
        };
    }
}
