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

use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use MuckiAdmin2FA\OAuth\GrantRegistrar;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use MuckiAdmin2FA\Email\CodeMailFailureSubscriber;
use Shopware\Core\Content\Mail\Service\MailSender;
use Shopware\Core\Content\Mail\Subscriber\FailedMessageSubscriber;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\Framework\Api\Controller\AuthController;
use Shopware\Core\Framework\Context;
use Shopware\Core\Maintenance\Staging\Event\SetupStagingEvent;
use Shopware\Core\Framework\Api\EventListener\Authentication\ApiAuthenticationListener;
use Shopware\Core\Framework\RateLimiter\RateLimiter;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Mailer\Event\FailedMessageEvent;

/**
 * Drift guard (spec §5.1): the plugin mirrors @internal core code instead of decorating it. These tests fail as soon
 * as a Shopware update changes one of the places we rely on, so the mirror can be re-checked before release:
 * - the core registers its grants in ApiAuthenticationListener::setupOAuth (kernel.request, priority 128), which our
 *   GrantRegistrar (priority 127) overrides;
 * - the core "password" grant (6.6 League PasswordGrant, 6.7 ShopwarePasswordGrantType) and what it does before
 *   issuing tokens (6.7: UserService::removeExternalToken, mirrored by ExternalTokenRemover);
 * - the League methods TwoFactorPasswordGrant/TwoFactorGrant override or call;
 * - the rate-limiter keys AuthController::token builds and resets (mirrored by OAuthRateLimitResetter);
 * - the core mail pieces CodeMailer mirrors (config keys of MailSender/staging, StringTemplateRenderer::render) and
 *   the core FailedMessageSubscriber that CodeMailFailureSubscriber must run before.
 * Unit level (reflection and core source only), so it runs in every CI combination.
 */
final class CoreDriftTest extends TestCase
{
    private const SHOPWARE_PASSWORD_GRANT = 'Shopware\Core\Framework\Sso\ShopwarePasswordGrantType';
    private const GRANT_TYPE_FACTORY = 'Shopware\Core\Framework\Api\OAuth\GrantTypeFactory';
    private const SSO_USER_SERVICE = 'Shopware\Core\Framework\Sso\UserService\UserService';

    public function testCoreRegistersGrantsRightBeforeOurRegistrar(): void
    {
        $events = ApiAuthenticationListener::getSubscribedEvents();

        static::assertContains(['setupOAuth', 128], $events[KernelEvents::REQUEST] ?? []);
        static::assertSame(127, GrantRegistrar::PRIORITY);
    }

    public function testCorePasswordGrantIsTheOneWeReplace(): void
    {
        if (!self::is67()) {
            $setup = self::source(ApiAuthenticationListener::class, 'setupOAuth');
            static::assertStringContainsString('newPasswordGrant($this->userRepository,$this->refreshTokenRepository)', $setup);

            return;
        }

        static::assertTrue(is_subclass_of(self::SHOPWARE_PASSWORD_GRANT, PasswordGrant::class));
        $factory = self::source(self::GRANT_TYPE_FACTORY, 'createGrantTypes');
        static::assertStringContainsString('newShopwarePasswordGrantType(', $factory);
    }

    /**
     * 6.7: the core grant only adds removeExternalToken before the League flow. If this body changes, re-check
     * TwoFactorPasswordGrant::respondToAccessTokenRequest and ExternalTokenRemover.
     */
    public function testShopwarePasswordGrantBodyIsUnchanged(): void
    {
        if (!self::is67()) {
            static::assertFalse(class_exists(self::SHOPWARE_PASSWORD_GRANT));

            return;
        }

        static::assertSame(
            'publicfunctionrespondToAccessTokenRequest(ServerRequestInterface$request,ResponseTypeInterface$responseType,'
            . '\DateInterval$accessTokenTTL):ResponseTypeInterface{$client=$this->validateClient($request);'
            . '$user=$this->validateUser($request,$client);$this->userService->removeExternalToken($user->getIdentifier());'
            . 'returnparent::respondToAccessTokenRequest($request,$responseType,$accessTokenTTL);}',
            self::source(self::SHOPWARE_PASSWORD_GRANT, 'respondToAccessTokenRequest')
        );
        $remove = new \ReflectionMethod(self::SSO_USER_SERVICE, 'removeExternalToken');
        static::assertSame('string', (string) $remove->getParameters()[0]->getType());
    }

    public function testLeagueMethodsWeOverrideOrCallKeepTheirShape(): void
    {
        $respond = new \ReflectionMethod(PasswordGrant::class, 'respondToAccessTokenRequest');
        static::assertSame(
            [ServerRequestInterface::class, ResponseTypeInterface::class, \DateInterval::class],
            array_map(static fn (\ReflectionParameter $p): string => (string) $p->getType(), $respond->getParameters())
        );

        foreach (['validateClient', 'validateUser', 'validateScopes', 'getRequestParameter', 'getClientEntityOrFail', 'issueAccessToken', 'issueRefreshToken'] as $method) {
            static::assertTrue(method_exists(AbstractGrant::class, $method) || method_exists(PasswordGrant::class, $method), $method);
        }
    }

    public function testAuthControllerRateLimitKeysMatchOurResetter(): void
    {
        $token = self::source(AuthController::class, 'token');

        if (!\defined(RateLimiter::class . '::OAUTH_USER')) {
            // Up to 6.6.10.x raw, later 6.6 patches (6.6.10.34) normalised; the resetter resets both on 6.6.
            static::assertThat($token, static::logicalOr(
                static::stringContains("\$cacheKey=\$request->get('username').'-'.\$request->getClientIp();"),
                static::stringContains("\$cacheKey=mb_strtolower(mb_trim(\$request->request->getString('username'))).'-'.\$request->getClientIp();")
            ));
            static::assertStringContainsString('$this->rateLimiter->reset(RateLimiter::OAUTH,$cacheKey);', $token);

            return;
        }

        static::assertStringContainsString("\$usernameKey=mb_strtolower(mb_trim(\$request->request->getString('username')));", $token);
        static::assertStringContainsString("\$combinedKey=\$usernameKey.'-'.\$clientIpKey;", $token);
        static::assertStringContainsString('$this->rateLimiter->resetIfConfigured(RateLimiter::OAUTH_USER,$usernameKey);', $token);
        static::assertStringContainsString('$this->rateLimiter->resetIfConfigured(RateLimiter::OAUTH_CLIENT,$clientIpKey);', $token);
    }

    /**
     * CodeMailFailureSubscriber (priority 100) stops the event for code mails before the core writes log_entry.
     */
    public function testCoreFailedMessageSubscriberRunsAfterOurs(): void
    {
        static::assertSame([FailedMessageEvent::class => 'logEvent'], FailedMessageSubscriber::getSubscribedEvents());
        static::assertGreaterThan(0, CodeMailFailureSubscriber::PRIORITY);
    }

    /**
     * CodeMailer reads these keys itself instead of going through MailSender (which is bypassed on purpose).
     */
    public function testMailConfigKeysCodeMailerMirrors(): void
    {
        static::assertSame('core.mailerSettings.disableDelivery', MailSender::DISABLE_MAIL_DELIVERY);
        static::assertSame('core.staging', SetupStagingEvent::CONFIG_FLAG);
    }

    public function testStringTemplateRendererSignature(): void
    {
        $render = new \ReflectionMethod(StringTemplateRenderer::class, 'render');

        static::assertSame(
            ['string', 'array', Context::class, 'bool'],
            array_map(static fn (\ReflectionParameter $p): string => (string) $p->getType(), $render->getParameters())
        );
        static::assertSame('string', (string) $render->getReturnType());
    }

    private static function is67(): bool
    {
        return class_exists(self::GRANT_TYPE_FACTORY);
    }

    /**
     * Method source without any whitespace, so formatting changes do not count as drift.
     */
    private static function source(string $class, string $method): string
    {
        $reflection = new \ReflectionMethod($class, $method);
        $lines = file((string) $reflection->getFileName());
        static::assertIsArray($lines);
        $body = implode('', \array_slice($lines, $reflection->getStartLine() - 1, $reflection->getEndLine() - $reflection->getStartLine() + 1));

        return (string) preg_replace('/\s+/', '', $body);
    }
}
