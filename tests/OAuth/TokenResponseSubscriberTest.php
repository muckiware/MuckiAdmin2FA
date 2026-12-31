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

use MuckiAdmin2FA\OAuth\TokenResponseExtras;
use MuckiAdmin2FA\OAuth\TokenResponseSubscriber;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Contracts\Service\ResetInterface;

final class TokenResponseSubscriberTest extends TestCase
{
    private TokenResponseExtras $extras;

    protected function setUp(): void
    {
        $this->extras = new TokenResponseExtras();
    }

    public function testSubscribesToKernelResponse(): void
    {
        static::assertArrayHasKey(KernelEvents::RESPONSE, TokenResponseSubscriber::getSubscribedEvents());
        static::assertInstanceOf(ResetInterface::class, $this->extras);
    }

    public function testAddsExtrasOnlyForTokenRoute(): void
    {
        $this->extras->setDeviceToken('device-token');
        $this->extras->setRecoveryCodes(['aaaaa-bbbbb', 'ccccc-ddddd']);
        $response = $this->dispatch('api.oauth.token', new JsonResponse(['access_token' => 'jwt', 'expires_in' => 600]));

        static::assertSame(
            ['access_token' => 'jwt', 'expires_in' => 600, 'mucki_2fa_device' => 'device-token', 'mucki_2fa_recovery_codes' => ['aaaaa-bbbbb', 'ccccc-ddddd']],
            json_decode((string) $response->getContent(), true)
        );
        static::assertSame([], $this->extras->all(), 'extras are handed out only once');

        $this->extras->setDeviceToken('device-token');
        $other = $this->dispatch('api.info.openapi3', new JsonResponse(['access_token' => 'jwt']));
        static::assertSame(['access_token' => 'jwt'], json_decode((string) $other->getContent(), true));
    }

    public function testLeavesUnsetExtrasOut(): void
    {
        $this->extras->setDeviceToken('device-token');
        $response = $this->dispatch('api.oauth.token', new JsonResponse(['access_token' => 'jwt']));

        static::assertSame(['access_token' => 'jwt', 'mucki_2fa_device' => 'device-token'], json_decode((string) $response->getContent(), true));
    }

    public function testLeavesErrorResponsesUntouched(): void
    {
        $this->extras->setDeviceToken('device-token');
        $body = (string) json_encode(['error' => 'invalid_grant']);
        $response = $this->dispatch('api.oauth.token', new Response($body, 400, ['Content-Type' => 'application/json']));

        static::assertSame($body, $response->getContent());
        static::assertSame([], $this->extras->all(), 'a failed request must not leave extras for the next one');
    }

    public function testLeavesNonJsonBodyUntouched(): void
    {
        $this->extras->setDeviceToken('device-token');
        $response = $this->dispatch('api.oauth.token', new Response('not json', 200));

        static::assertSame('not json', $response->getContent());
    }

    public function testResetClearsExtras(): void
    {
        $this->extras->setDeviceToken('device-token');
        $this->extras->setRecoveryCodes(['aaaaa-bbbbb']);
        $this->extras->reset();

        static::assertSame([], $this->extras->all());
    }

    private function dispatch(string $route, Response $response): Response
    {
        $request = new Request();
        $request->attributes->set('_route', $route);
        $event = new ResponseEvent($this->createMock(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $response);
        (new TokenResponseSubscriber($this->extras))->onResponse($event);

        return $event->getResponse();
    }
}
