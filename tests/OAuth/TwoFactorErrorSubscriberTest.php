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

use League\OAuth2\Server\Exception\OAuthServerException;
use MuckiAdmin2FA\Challenge\IssuedChallenge;
use MuckiAdmin2FA\Email\SendOutcome;
use MuckiAdmin2FA\OAuth\LoginDecision;
use MuckiAdmin2FA\OAuth\TwoFactorErrorSubscriber;
use MuckiAdmin2FA\OAuth\TwoFactorLockedException;
use MuckiAdmin2FA\OAuth\TwoFactorRequiredException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;

final class TwoFactorErrorSubscriberTest extends TestCase
{
    public function testRunsBeforeTheCoreResponseExceptionListener(): void
    {
        // Shopware's ResponseExceptionListener listens with priority -1 in 6.6 and 6.7.
        $events = TwoFactorErrorSubscriber::getSubscribedEvents();
        static::assertSame([['onException', TwoFactorErrorSubscriber::PRIORITY]], $events[KernelEvents::EXCEPTION]);
        static::assertGreaterThan(-1, TwoFactorErrorSubscriber::PRIORITY);
    }

    public function testRendersRequiredPayloadTopLevel(): void
    {
        $decision = LoginDecision::loginChallenge(new IssuedChallenge('challenge-token', new \DateTimeImmutable()), ['totp'], 'totp', 30);
        $event = $this->event('api.oauth.token', TwoFactorRequiredException::fromDecision($decision));

        (new TwoFactorErrorSubscriber())->onException($event);

        $response = $event->getResponse();
        static::assertNotNull($response);
        static::assertSame(401, $response->getStatusCode());
        static::assertFalse($response->headers->has('Retry-After'));
        static::assertStringContainsString('application/json', (string) $response->headers->get('Content-Type'));
        static::assertSame([
            'error' => 'mucki_2fa_required',
            'error_description' => 'A second factor is required to complete the login.',
            'challenge' => 'challenge-token',
            'expires_in' => 300,
            'methods' => ['totp'],
            'preferred_method' => 'totp',
            'setup_required' => false,
            'remember_device_days' => 30,
            'email_hint' => null,
        ], json_decode((string) $response->getContent(), true));
    }

    public function testRendersEmailFieldsOfAThrottledAutomaticSend(): void
    {
        $decision = LoginDecision::loginChallenge(new IssuedChallenge('challenge-token', new \DateTimeImmutable()), ['email'], null, 30)
            ->withEmail('a***@b.de', new SendOutcome(SendOutcome::THROTTLED, 42, 'a***@b.de'));
        $event = $this->event('api.oauth.token', TwoFactorRequiredException::fromDecision($decision));

        (new TwoFactorErrorSubscriber())->onException($event);

        $data = json_decode((string) $event->getResponse()?->getContent(), true);
        static::assertIsArray($data);
        static::assertSame('a***@b.de', $data['email_hint'] ?? null);
        static::assertFalse($data['email_sent'] ?? null);
        static::assertSame(42, $data['email_resend_in'] ?? null);
        static::assertSame('throttled', $data['email_error'] ?? null);
    }

    public function testRendersLockedError(): void
    {
        $event = $this->event('api.oauth.token', TwoFactorLockedException::create(420));

        (new TwoFactorErrorSubscriber())->onException($event);

        $response = $event->getResponse();
        static::assertNotNull($response);
        static::assertSame(429, $response->getStatusCode());
        static::assertSame('420', $response->headers->get('Retry-After'));
        $data = json_decode((string) $response->getContent(), true);
        static::assertIsArray($data);
        static::assertSame(['error', 'error_description', 'retry_after'], array_keys($data));
        static::assertSame('mucki_2fa_locked', $data['error']);
        static::assertSame(420, $data['retry_after']);
    }

    public function testIgnoresNonMuckiOAuthErrors(): void
    {
        $event = $this->event('api.oauth.token', OAuthServerException::invalidGrant('expired'));

        (new TwoFactorErrorSubscriber())->onException($event);

        static::assertNull($event->getResponse());
    }

    public function testIgnoresOtherRoutes(): void
    {
        $decision = LoginDecision::loginChallenge(new IssuedChallenge('challenge-token', new \DateTimeImmutable()), ['totp'], null, 0);
        $event = $this->event('api.info.openapi3', TwoFactorRequiredException::fromDecision($decision));

        (new TwoFactorErrorSubscriber())->onException($event);

        static::assertNull($event->getResponse());
    }

    public function testIgnoresOtherExceptions(): void
    {
        $event = $this->event('api.oauth.token', new \RuntimeException('mucki_2fa_required'));

        (new TwoFactorErrorSubscriber())->onException($event);

        static::assertNull($event->getResponse());
    }

    private function event(string $route, \Throwable $e): ExceptionEvent
    {
        $request = new Request();
        $request->attributes->set('_route', $route);

        return new ExceptionEvent($this->createMock(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $e);
    }
}
