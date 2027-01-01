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

use League\OAuth2\Server\AuthorizationServer;
use MuckiAdmin2FA\OAuth\GrantRegistrar;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;

final class GrantRegistrarTest extends TestCase
{
    public function testSubscribesRightAfterCoreSetup(): void
    {
        static::assertSame([KernelEvents::REQUEST => [['onRequest', 127]]], GrantRegistrar::getSubscribedEvents());
    }

    public function testDoesNothingForSubRequest(): void
    {
        $server = $this->createMock(AuthorizationServer::class);
        $server->expects(static::never())->method('enableGrantType');
        $factoryCalls = 0;
        $factory = static function () use (&$factoryCalls): never {
            ++$factoryCalls;

            throw new \LogicException('must not build a grant for a sub-request');
        };

        $event = new RequestEvent($this->createMock(HttpKernelInterface::class), new Request(), HttpKernelInterface::SUB_REQUEST);
        (new GrantRegistrar($server, 'PT10M', 'P1W', $factory, $factory))->onRequest($event);

        static::assertSame(0, $factoryCalls);
    }
}
