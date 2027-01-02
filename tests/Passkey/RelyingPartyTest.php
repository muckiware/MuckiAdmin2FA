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

use MuckiAdmin2FA\Passkey\RelyingParty;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class RelyingPartyTest extends TestCase
{
    public function testHttpRequestGivesNull(): void
    {
        static::assertNull(RelyingParty::fromRequest(Request::create('http://admin.test/admin')));
    }

    public function testOriginAddsNonDefaultPort(): void
    {
        $rp = RelyingParty::fromRequest(Request::create('https://admin.test:8443/admin'));

        static::assertNotNull($rp);
        static::assertSame('admin.test', $rp->id);
        static::assertSame('https://admin.test:8443', $rp->origin);
    }

    public function testDefaultPortOmitted(): void
    {
        $rp = RelyingParty::fromRequest(Request::create('https://Admin.Test/admin'));

        static::assertNotNull($rp);
        static::assertSame('admin.test', $rp->id);
        static::assertSame('https://admin.test', $rp->origin);
    }

    public function testResolverUsesMainRequest(): void
    {
        $stack = new RequestStack();
        static::assertNull((new RelyingPartyResolver($stack))->current(), 'no request');

        $stack->push(Request::create('https://admin.test/api/oauth/token'));
        $stack->push(Request::create('http://sub.admin.test/internal'));

        static::assertSame('https://admin.test', (new RelyingPartyResolver($stack))->current()?->origin);
    }

    public function testResolverWithoutHttpsGivesNull(): void
    {
        $stack = new RequestStack();
        $stack->push(Request::create('http://admin.test/api/oauth/token'));

        static::assertNull((new RelyingPartyResolver($stack))->current());
    }
}
