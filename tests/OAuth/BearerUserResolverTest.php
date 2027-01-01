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

use Doctrine\DBAL\Connection;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use MuckiAdmin2FA\OAuth\BearerUserResolver;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Api\OAuth\SymfonyBearerTokenValidator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class BearerUserResolverTest extends TestCase
{
    private function resolver(RequestStack $stack): BearerUserResolver
    {
        // The validator is a final readonly core class: use a real one that rejects every token.
        $validator = new SymfonyBearerTokenValidator(
            $this->createMock(AccessTokenRepositoryInterface::class),
            $this->createMock(Connection::class),
            Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText(str_repeat('k', 32)))
        );

        return new BearerUserResolver($stack, $validator);
    }

    private static function stack(?string $authorization): RequestStack
    {
        $request = Request::create('/api/oauth/token', 'POST');
        if ($authorization !== null) {
            $request->headers->set('Authorization', $authorization);
        }
        $stack = new RequestStack();
        $stack->push($request);

        return $stack;
    }

    public function testReturnsNullWhenValidatorThrows(): void
    {
        $stack = self::stack('Bearer not-a-jwt');

        static::assertNull($this->resolver($stack)->resolve());
        static::assertFalse($stack->getMainRequest()?->attributes->has('oauth_user_id'), 'the real request stays untouched');
    }

    public function testReturnsNullWithoutHeaderOrRequest(): void
    {
        static::assertNull($this->resolver(self::stack(null))->resolve());
        static::assertNull($this->resolver(new RequestStack())->resolve());
    }
}
