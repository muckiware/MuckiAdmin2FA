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

use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Runs right after the core ApiAuthenticationListener::setupOAuth (kernel.request, priority 128),
 * replaces the core "password" grant by TwoFactorPasswordGrant (grants are keyed by identifier) and adds
 * the "mucki_2fa" grant. Both get the TTLs the core gives its password grant: the access token TTL via
 * enableGrantType, the refresh token TTL via setRefreshTokenTTL (6.6 inline in setupOAuth, 6.7 in
 * GrantTypeFactory; both from shopware.api.access_token_ttl / shopware.api.refresh_token_ttl).
 * All other grants stay untouched.
 */
final readonly class GrantRegistrar implements EventSubscriberInterface
{
    public const PRIORITY = 127;

    /**
     * @param \Closure(): TwoFactorPasswordGrant $passwordGrantFactory returns a fresh grant per call
     * @param \Closure(): TwoFactorGrant $twoFactorGrantFactory returns a fresh grant per call
     */
    public function __construct(
        private AuthorizationServer $authorizationServer,
        private string $accessTokenTtl,
        private string $refreshTokenTtl,
        private \Closure $passwordGrantFactory,
        private \Closure $twoFactorGrantFactory,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => [['onRequest', self::PRIORITY]]];
    }

    public function onRequest(RequestEvent $e): void
    {
        if (!$e->isMainRequest()) {
            return;
        }

        $this->enable(($this->passwordGrantFactory)());
        $this->enable(($this->twoFactorGrantFactory)());
    }

    private function enable(GrantTypeInterface $grant): void
    {
        $grant->setRefreshTokenTTL(new \DateInterval($this->refreshTokenTtl));
        $this->authorizationServer->enableGrantType($grant, new \DateInterval($this->accessTokenTtl));
    }
}
