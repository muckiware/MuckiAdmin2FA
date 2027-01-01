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
namespace MuckiAdmin2FA\OAuth;

use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * The core AuthController resets its OAuth rate limiter only when the token request returns normally.
 * A correct password that ends in a 2FA challenge (exception) would otherwise count like a failure,
 * so after ~10 logins a day a 2FA user gets throttled. This resets exactly what the core resets on success,
 * with the key the running core builds:
 * - 6.6: `$request->get('username') . '-' . $request->getClientIp()`, only RateLimiter::OAUTH; later 6.6 patches
 *   (6.6.10.34) normalise the username like 6.7 but still lack OAUTH_USER, so on 6.6 both keys are reset.
 * - 6.7: username `mb_strtolower(mb_trim(body username))`; resets OAUTH (`user-ip`), and if configured
 *   OAUTH_USER (`user`) and OAUTH_CLIENT (`ip`).
 * The version is detected by the core's own API: RateLimiter::OAUTH_USER only exists since that change.
 * The factor step has its own limits (challenge attempts, LoginLockout).
 */
final readonly class OAuthRateLimitResetter
{
    public function __construct(
        private RateLimiter $rateLimiter,
        private RequestStack $requestStack,
        private ?bool $normaliseUsername = null,
    ) {
    }

    public static function coreNormalisesUsername(): bool
    {
        return \defined(RateLimiter::class . '::OAUTH_USER');
    }

    /**
     * @return array{combined: string, username: string, client: string}
     */
    public static function keys(Request $request, bool $normaliseUsername): array
    {
        $client = (string) $request->getClientIp();
        if ($normaliseUsername) {
            $username = mb_strtolower(mb_trim($request->request->getString('username')));
        } else {
            $raw = $request->get('username');
            $username = is_scalar($raw) ? (string) $raw : '';
        }

        return ['combined' => $username . '-' . $client, 'username' => $username, 'client' => $client];
    }

    public function reset(): void
    {
        try {
            $request = $this->requestStack->getMainRequest();
            if ($request === null) {
                return;
            }

            $normalise = $this->normaliseUsername ?? self::coreNormalisesUsername();
            $keys = self::keys($request, $normalise);
            $this->rateLimiter->reset(RateLimiter::OAUTH, $keys['combined']);
            if (!$normalise) {
                // Later 6.6 patches (e.g. 6.6.10.34) already build the normalised OAUTH key without having
                // OAUTH_USER; resetting an unused key is harmless.
                $normalised = self::keys($request, true)['combined'];
                if ($normalised !== $keys['combined']) {
                    $this->rateLimiter->reset(RateLimiter::OAUTH, $normalised);
                }
            }
            if ($normalise) {
                // 6.7 only (guarded by $normalise); 6.6 has neither the constants nor the method.
                // @phpstan-ignore classConstant.notFound, method.notFound
                $this->rateLimiter->resetIfConfigured(RateLimiter::OAUTH_USER, $keys['username']);
                // @phpstan-ignore classConstant.notFound, method.notFound
                $this->rateLimiter->resetIfConfigured(RateLimiter::OAUTH_CLIENT, $keys['client']);
            }
        } catch (\Throwable) {
            // Never break a login because the limiter storage is unavailable; worst case the core throttles.
        }
    }
}
