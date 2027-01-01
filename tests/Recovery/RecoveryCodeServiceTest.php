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
namespace MuckiAdmin2FA\tests\Recovery;

use MuckiAdmin2FA\Persistence\RecoveryCodeStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use PHPUnit\Framework\TestCase;

final class RecoveryCodeServiceTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';

    /**
     * @param list<array{id: string, hash: string, used: bool}> $rows
     * @param bool $markUsedResult
     */
    private function fakeRepository(array &$rows, bool $markUsedResult = true): RecoveryCodeStorage
    {
        return new class ($rows, $markUsedResult) implements RecoveryCodeStorage {
            /** @param list<array{id: string, hash: string, used: bool}> $rows */
            public function __construct(private array &$rows, private readonly bool $markUsedResult)
            {
            }

            public function replaceAll(string $userId, array $hashes): void
            {
                $this->rows = [];
                foreach ($hashes as $i => $hash) {
                    $this->rows[] = ['id' => 'id' . $i . '-' . substr($hash, -6), 'hash' => $hash, 'used' => false];
                }
            }

            public function deleteAllForUser(string $userId): void
            {
                $this->rows = [];
            }

            public function listUnused(string $userId): array
            {
                $out = [];
                foreach ($this->rows as $row) {
                    if (!$row['used']) {
                        $out[] = ['id' => $row['id'], 'hash' => $row['hash']];
                    }
                }

                return $out;
            }

            public function markUsed(string $id): bool
            {
                if (!$this->markUsedResult) {
                    return false;
                }
                foreach ($this->rows as &$row) {
                    if ($row['id'] === $id && !$row['used']) {
                        $row['used'] = true;

                        return true;
                    }
                }

                return false;
            }
        };
    }

    public function testRegenerateReturnsTenUniqueCodesInFormat(): void
    {
        $rows = [];
        $codes = (new RecoveryCodeService($this->fakeRepository($rows)))->regenerate(self::USER);
        static::assertCount(10, $codes);
        static::assertCount(10, array_unique($codes));
        foreach ($codes as $code) {
            static::assertMatchesRegularExpression('/^[a-z2-7]{5}-[a-z2-7]{5}$/', $code);
        }
    }

    public function testStoresOnlyHashes(): void
    {
        $rows = [];
        $codes = (new RecoveryCodeService($this->fakeRepository($rows)))->regenerate(self::USER);
        static::assertCount(10, $rows);
        $hashes = array_column($rows, 'hash');
        foreach ($codes as $code) {
            static::assertNotContains($code, $hashes);
            $plain = str_replace('-', '', $code);
            $matches = array_filter($hashes, static fn (string $hash): bool => password_verify($plain, $hash));
            static::assertCount(1, $matches, 'each code matches exactly one stored hash');
        }
        foreach ($hashes as $hash) {
            static::assertStringStartsWith('$', $hash);
        }
    }

    public function testConsumeIsSingleUse(): void
    {
        $rows = [];
        $service = new RecoveryCodeService($this->fakeRepository($rows));
        $codes = $service->regenerate(self::USER);
        static::assertTrue($service->consume(self::USER, $codes[3]));
        static::assertFalse($service->consume(self::USER, $codes[3]));
        static::assertSame(9, $service->remaining(self::USER));
    }

    public function testConsumeNormalisesInput(): void
    {
        $rows = [];
        $service = new RecoveryCodeService($this->fakeRepository($rows));
        $codes = $service->regenerate(self::USER);
        $messy = '  ' . strtoupper(substr($codes[0], 0, 5)) . ' ' . strtoupper(substr($codes[0], 6)) . "\t";
        static::assertTrue($service->consume(self::USER, $messy));
        static::assertTrue($service->consume(self::USER, str_replace('-', '', $codes[1])));
    }

    public function testConsumeRejectsWrongCode(): void
    {
        $rows = [];
        $service = new RecoveryCodeService($this->fakeRepository($rows));
        $service->regenerate(self::USER);
        static::assertFalse($service->consume(self::USER, 'aaaaa-aaaaa'));
        static::assertFalse($service->consume(self::USER, ''));
        static::assertSame(10, $service->remaining(self::USER));
    }

    public function testRegenerateInvalidatesOld(): void
    {
        $rows = [];
        $service = new RecoveryCodeService($this->fakeRepository($rows));
        $old = $service->regenerate(self::USER);
        $service->regenerate(self::USER);
        static::assertFalse($service->consume(self::USER, $old[0]));
    }

    public function testConsumeFailsWhenAlreadyMarkedConcurrently(): void
    {
        $rows = [];
        $service = new RecoveryCodeService($this->fakeRepository($rows, false));
        $codes = $service->regenerate(self::USER);
        static::assertFalse($service->consume(self::USER, $codes[0]));
    }
}
