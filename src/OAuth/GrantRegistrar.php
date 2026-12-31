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
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Runs right after the core ApiAuthenticationListener::setupOAuth (kernel.request, priority 128) and
 * replaces the core "password" grant by TwoFactorPasswordGrant (grants are keyed by identifier).
 * All other grants stay untouched.
 */
final readonly class GrantRegistrar implements EventSubscriberInterface
{
    public const PRIORITY = 127;

    /**
     * @param \Closure(): TwoFactorPasswordGrant $passwordGrantFactory returns a fresh grant per call
     */
    public function __construct(
        private AuthorizationServer $authorizationServer,
        private string $accessTokenTtl,
        private string $refreshTokenTtl,
        private \Closure $passwordGrantFactory,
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

        $passwordGrant = ($this->passwordGrantFactory)();
        $passwordGrant->setRefreshTokenTTL(new \DateInterval($this->refreshTokenTtl));

        $this->authorizationServer->enableGrantType($passwordGrant, new \DateInterval($this->accessTokenTtl));
    }
}
