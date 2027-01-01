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
namespace MuckiAdmin2FA\tests\OAuth;

use MuckiAdmin2FA\OAuth\OAuthRateLimitResetter;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class OAuthRateLimitResetterTest extends TestCase
{
    private static function stack(string $username, string $ip = '10.0.0.7'): RequestStack
    {
        $stack = new RequestStack();
        $stack->push(Request::create('/api/oauth/token', 'POST', ['username' => $username], [], [], ['REMOTE_ADDR' => $ip]));

        return $stack;
    }

    private static function coreHasResetIfConfigured(): bool
    {
        return method_exists(RateLimiter::class, 'resetIfConfigured');
    }

    public function testKeysWithCoreNormalisation(): void
    {
        $keys = OAuthRateLimitResetter::keys(self::stack("  ÄdMin \n")->getMainRequest() ?? new Request(), true);

        static::assertSame(['combined' => 'ädmin-10.0.0.7', 'username' => 'ädmin', 'client' => '10.0.0.7'], $keys);
    }

    public function testKeysWithoutNormalisation(): void
    {
        $keys = OAuthRateLimitResetter::keys(self::stack(' Admin ')->getMainRequest() ?? new Request(), false);

        static::assertSame(' Admin -10.0.0.7', $keys['combined']);
    }

    public function testResetUsesNormalisedKeysAndOptionalLimiters(): void
    {
        if (!self::coreHasResetIfConfigured()) {
            static::markTestSkipped('RateLimiter::resetIfConfigured() only exists since 6.7 (normalised keys are 6.7-only).');
        }

        $limiter = $this->createMock(RateLimiter::class);
        $limiter->expects(static::once())->method('reset')->with(RateLimiter::OAUTH, 'admin-10.0.0.7');
        $limiter->expects(static::exactly(2))->method('resetIfConfigured')->willReturnCallback(
            static function (string $route, string $key): void {
                static::assertContains([$route, $key], [['oauth_user', 'admin'], ['oauth_client', '10.0.0.7']]);
            }
        );

        (new OAuthRateLimitResetter($limiter, self::stack(' Admin'), true))->reset();
    }

    /**
     * 6.6 up to 6.6.10.x builds the raw key, later 6.6 patches (e.g. 6.6.10.34) the normalised one - both
     * without RateLimiter::OAUTH_USER. Without the 6.7 limiters both OAUTH keys are reset.
     */
    public function testResetWithoutNormalisationResetsRawAndNormalisedOauthKey(): void
    {
        $limiter = $this->createMock(RateLimiter::class);
        $resetKeys = [];
        $limiter->expects(static::exactly(2))->method('reset')->willReturnCallback(
            static function (string $route, string $key) use (&$resetKeys): void {
                static::assertSame(RateLimiter::OAUTH, $route);
                $resetKeys[] = $key;
            }
        );
        if (self::coreHasResetIfConfigured()) {
            // 6.6 has no resetIfConfigured(), so there is nothing that could be called by mistake.
            $limiter->expects(static::never())->method('resetIfConfigured');
        }

        (new OAuthRateLimitResetter($limiter, self::stack(' Admin'), false))->reset();

        static::assertSame([' Admin-10.0.0.7', 'admin-10.0.0.7'], $resetKeys);
    }

    public function testResetWithoutNormalisationResetsOnceWhenBothKeysAreEqual(): void
    {
        $limiter = $this->createMock(RateLimiter::class);
        $limiter->expects(static::once())->method('reset')->with(RateLimiter::OAUTH, 'admin-10.0.0.7');

        (new OAuthRateLimitResetter($limiter, self::stack('admin'), false))->reset();
    }

    public function testDetectsRunningCoreVersion(): void
    {
        static::assertSame(\defined(RateLimiter::class . '::OAUTH_USER'), OAuthRateLimitResetter::coreNormalisesUsername());
    }

    public function testNeverThrows(): void
    {
        $limiter = $this->createMock(RateLimiter::class);
        $limiter->method('reset')->willThrowException(new \RuntimeException('cache down'));

        (new OAuthRateLimitResetter($limiter, self::stack('admin'), true))->reset();
        (new OAuthRateLimitResetter($limiter, new RequestStack(), true))->reset();

        $this->addToAssertionCount(1);
    }
}
