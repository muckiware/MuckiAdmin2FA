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
namespace MuckiAdmin2FA\tests\Passkey;

use lbuchs\WebAuthn\WebAuthnException;
use MuckiAdmin2FA\Passkey\LibraryCall;
use MuckiAdmin2FA\Passkey\PasskeyException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * PHPUnit lowers error_reporting() while a test runs (its own handler still sees everything); the production default
 * reports all errors, so the tests that exercise the handler run with E_ALL.
 */
final class LibraryCallTest extends TestCase
{
    private int $previousReporting;

    protected function setUp(): void
    {
        $this->previousReporting = error_reporting(E_ALL);
    }

    protected function tearDown(): void
    {
        error_reporting($this->previousReporting);
    }

    public function testReturnsTheResult(): void
    {
        static::assertSame(42, LibraryCall::run(static fn (): int => 42));
    }

    public function testDeprecationsAndSilencedErrorsAreNotHandled(): void
    {
        static::assertFalse(LibraryCall::handleError(E_DEPRECATED));
        static::assertFalse(LibraryCall::handleError(E_USER_DEPRECATED));

        error_reporting(E_ALL & ~E_WARNING);
        static::assertFalse(LibraryCall::handleError(E_WARNING), 'silenced via error_reporting');
    }

    public function testDeprecationInsideTheCallDoesNotReject(): void
    {
        // The handler declines, PHP's standard handling takes over: keep it quiet in the test output.
        $display = ini_set('display_errors', '0');
        $log = ini_set('log_errors', '0');
        try {
            $result = LibraryCall::run(static function (): string {
                trigger_error('library uses an old API', E_USER_DEPRECATED);

                return 'ok';
            });
        } finally {
            ini_set('display_errors', (string) $display);
            ini_set('log_errors', (string) $log);
        }

        static::assertSame('ok', $result);
    }

    public function testWarningsAndNoticesAreThrown(): void
    {
        foreach ([E_WARNING, E_NOTICE, E_USER_WARNING, E_USER_NOTICE] as $severity) {
            try {
                LibraryCall::handleError($severity);
                static::fail('expected ErrorException for ' . $severity);
            } catch (\ErrorException $e) {
                static::assertSame($severity, $e->getSeverity());
            }
        }
    }

    /**
     * @return iterable<string, array{\Closure(): mixed, string}>
     */
    public static function failures(): iterable
    {
        yield 'warning' => [static fn (): mixed => trigger_error('Undefined array key 1', E_USER_WARNING), 'signature'];
        yield 'thrown Error' => [static fn (): never => throw new \Error('raw data'), 'signature'];
        yield 'runtime exception' => [static fn (): never => throw new \RuntimeException('raw data'), 'signature'];
        yield 'library signature' => [static fn (): never => throw new WebAuthnException('x', WebAuthnException::INVALID_SIGNATURE), 'signature'];
        yield 'library user verification' => [static fn (): never => throw new WebAuthnException('x', WebAuthnException::USER_VERIFICATED), 'user_verification'];
        yield 'passkey exception passes' => [static fn (): never => throw PasskeyException::origin(), 'origin'];
    }

    #[DataProvider('failures')]
    public function testFailuresAreRejectedWithoutRawData(\Closure $call, string $reason): void
    {
        $handlerBefore = set_error_handler(static fn (): bool => false);
        restore_error_handler();
        try {
            LibraryCall::run($call);
            static::fail('expected PasskeyException');
        } catch (PasskeyException $e) {
            static::assertSame($reason, $e->reason);
            static::assertStringNotContainsString('raw data', $e->getMessage());
            static::assertNull($e->getPrevious());
        }
        $handlerAfter = set_error_handler(static fn (): bool => false);
        restore_error_handler();
        static::assertSame($handlerBefore, $handlerAfter, 'error handler restored');
    }
}
