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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Email\EmailCodeHasher;
use PHPUnit\Framework\TestCase;

final class EmailCodeHasherTest extends TestCase
{
    public function testGenerateYieldsSixDigitsOver200Runs(): void
    {
        $hasher = new EmailCodeHasher('secret');
        for ($i = 0; $i < 200; ++$i) {
            static::assertMatchesRegularExpression('/^\d{6}$/', $hasher->generate());
        }
    }

    public function testGenerateVaries(): void
    {
        $hasher = new EmailCodeHasher('secret');
        $codes = [];
        for ($i = 0; $i < 50; ++$i) {
            $codes[$hasher->generate()] = true;
        }
        static::assertGreaterThan(1, count($codes));
    }

    public function testHashIsDeterministicHexAndBoundToInputs(): void
    {
        $hasher = new EmailCodeHasher('secret');
        $hash = $hasher->hash('challenge-1', '012345');

        static::assertSame($hash, $hasher->hash('challenge-1', '012345'));
        static::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $hash);
        static::assertNotSame($hash, $hasher->hash('challenge-2', '012345'));
        static::assertNotSame($hash, $hasher->hash('challenge-1', '012346'));
        static::assertNotSame($hash, (new EmailCodeHasher('other'))->hash('challenge-1', '012345'));
    }

    public function testHashMatchesSpecifiedConstruction(): void
    {
        $key = hash_hmac('sha256', 'mucki_admin_2fa.email_code', 'secret', true);

        static::assertSame(
            hash_hmac('sha256', 'cid|000042', $key),
            (new EmailCodeHasher('secret'))->hash('cid', '000042')
        );
    }
}
