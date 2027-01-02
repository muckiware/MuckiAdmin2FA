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
namespace MuckiAdmin2FA\tests\Integration\OAuth;

use League\OAuth2\Server\Exception\OAuthServerException;
use MuckiAdmin2FA\Email\CodeMailFailureSubscriber;
use MuckiAdmin2FA\OAuth\ExternalTokenRemover;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Api\OAuth\ClientRepository;
use Shopware\Core\Content\Mail\Subscriber\FailedMessageSubscriber;
use Shopware\Core\Framework\Test\TestCaseBase\KernelTestBehaviour;
use Symfony\Component\Mailer\Event\FailedMessageEvent;
use Symfony\Component\Mailer\Transport\TransportInterface;

/**
 * Drift guard for the container wiring (complements the unit-level CoreDriftTest):
 * - 6.7: ExternalTokenRemover must really get the SSO UserService. It is injected with on-invalid="null", so a
 *   renamed core service would silently switch the 6.7 removeExternalToken step off.
 * - ClientRepository lets the administration client use only "password"/"refresh_token". TwoFactorGrant therefore
 *   validates the client as "password"; if the core starts accepting other grants, re-check that decision.
 * - CodeMailer sends through the service "mailer.transports" (bypassing the async Mailer); it must exist and be a
 *   transport, and CodeMailFailureSubscriber must be registered on the real dispatcher before the core subscriber.
 */
final class CoreWiringDriftTest extends TestCase
{
    use KernelTestBehaviour;

    private const SSO_USER_SERVICE = 'Shopware\Core\Framework\Sso\UserService\UserService';

    public function testExternalTokenRemoverGetsTheSsoUserServiceOn67(): void
    {
        $remover = $this->getContainer()->get(ExternalTokenRemover::class);
        $userService = (new \ReflectionProperty(ExternalTokenRemover::class, 'userService'))->getValue($remover);

        if (!class_exists(self::SSO_USER_SERVICE)) {
            static::assertNull($userService, '6.6 has no SSO UserService');

            return;
        }

        static::assertInstanceOf(self::SSO_USER_SERVICE, $userService);
        static::assertTrue(method_exists($userService, 'removeExternalToken'));
    }

    public function testAdministrationClientIsOnlyValidForPasswordAndRefreshToken(): void
    {
        $clients = $this->getContainer()->get(ClientRepository::class);

        static::assertTrue($clients->validateClient('administration', null, 'password'));
        static::assertTrue($clients->validateClient('administration', null, 'refresh_token'));

        // Any other grant with the administration client is rejected (both versions throw unsupportedGrantType).
        try {
            $valid = $clients->validateClient('administration', null, 'mucki_2fa');
        } catch (OAuthServerException) {
            $valid = false;
        }
        static::assertFalse($valid);
    }

    public function testMailerTransportsServiceIsATransport(): void
    {
        static::assertTrue($this->getContainer()->has('mailer.transports'));
        static::assertInstanceOf(TransportInterface::class, $this->getContainer()->get('mailer.transports'));
    }

    public function testCodeMailFailureSubscriberRunsBeforeTheCoreSubscriber(): void
    {
        $dispatcher = $this->getContainer()->get('event_dispatcher');
        $ours = null;
        $core = null;
        foreach ($dispatcher->getListeners(FailedMessageEvent::class) as $listener) {
            $object = \is_array($listener) ? $listener[0] : null;
            if ($object instanceof CodeMailFailureSubscriber) {
                $ours = $dispatcher->getListenerPriority(FailedMessageEvent::class, $listener);
            }
            if ($object instanceof FailedMessageSubscriber) {
                $core = $dispatcher->getListenerPriority(FailedMessageEvent::class, $listener);
            }
        }

        static::assertSame(CodeMailFailureSubscriber::PRIORITY, $ours);
        static::assertNotNull($core, 'core FailedMessageSubscriber is registered');
        static::assertGreaterThan($core, $ours);
    }
}
