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
namespace MuckiAdmin2FA\tests\Management;

use MuckiAdmin2FA\Management\ManagementException;
use PHPUnit\Framework\TestCase;

final class ManagementExceptionTest extends TestCase
{
    public function testThrottledCarriesRetryAfterInMeta(): void
    {
        $e = ManagementException::emailThrottled(42);
        $error = iterator_to_array($e->getErrors())[0];

        static::assertSame(429, $e->getStatusCode());
        static::assertSame('MUCKI_ADMIN_2FA__EMAIL_THROTTLED', $error['code']);
        static::assertSame(42, $error['meta']['retry_after'] ?? null);
        static::assertSame([], $error['meta']['parameters'] ?? null);
    }

    public function testExhaustedChallengeHasRetryAfterZeroNeverNegative(): void
    {
        $error = iterator_to_array(ManagementException::emailThrottled(-3)->getErrors())[0];

        static::assertSame(0, $error['meta']['retry_after'] ?? null);
    }

    public function testFailedIs503WithoutExtraMeta(): void
    {
        $e = ManagementException::emailFailed();
        $error = iterator_to_array($e->getErrors())[0];

        static::assertSame(503, $e->getStatusCode());
        static::assertSame('MUCKI_ADMIN_2FA__EMAIL_FAILED', $error['code']);
        static::assertSame(['parameters' => []], $error['meta']);
    }

    public function testMethodNotAllowedIs403(): void
    {
        $e = ManagementException::methodNotAllowed();
        $error = iterator_to_array($e->getErrors())[0];

        static::assertSame(403, $e->getStatusCode());
        static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', $error['code']);
        static::assertSame(['parameters' => []], $error['meta']);
    }

    public function testExistingErrorsKeepTheirShape(): void
    {
        $error = iterator_to_array(ManagementException::invalidInput('x')->getErrors())[0];

        static::assertSame(['status', 'code', 'title', 'detail', 'meta'], array_keys($error));
        static::assertSame(['parameters' => []], $error['meta']);
    }
}
