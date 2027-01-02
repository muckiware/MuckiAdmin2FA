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
namespace MuckiAdmin2FA\tests\Integration\Email;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Content\MailTemplate\Service\Event\MailBeforeSentEvent;
use Shopware\Core\Content\MailTemplate\Service\Event\MailBeforeValidateEvent;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Validation\PreWriteValidationEvent;
use Shopware\Core\Framework\DataAbstractionLayer\Write\WriteException;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Test\TestCaseBase\EventDispatcherBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mime\Email;

/**
 * Address change notice (Task 8): a DAL update of user.email for a user whose e-mail method was usable with the old
 * address mails the OLD address through the real core MailService. The finished Email is captured in
 * MailBeforeSentEvent and stopped there, so nothing leaves the test.
 */
final class EmailChangeTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use EventDispatcherBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    private const SHOP_KEYS = [
        'core.basicInformation.email' => 'shop-owner@example.test',
        'core.basicInformation.shopName' => 'Mucki Test Shop',
    ];

    /** @var list<Email> */
    private array $mails = [];
    /** @var array<string, mixed> */
    private array $originalShopConfig = [];

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach (self::SHOP_KEYS as $key => $value) {
            $this->originalShopConfig[$key] = $config->get($key);
            $config->set($key, $value);
        }
        // Deterministic template language (en-GB); by SQL so the subscriber does not see this write.
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE user SET locale_id = (SELECT id FROM locale WHERE code = :code) WHERE id = :id',
            ['code' => 'en-GB', 'id' => Uuid::fromHexToBytes($this->userId)]
        );

        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            MailBeforeSentEvent::class,
            function (MailBeforeSentEvent $event): void {
                $this->mails[] = $event->getMessage();
                $event->stopPropagation();
            }
        );
    }

    protected function tearDown(): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach ($this->originalShopConfig as $key => $value) {
            $config->set($key, $value);
        }
        $this->tearDownTokenEndpoint();
    }

    public function testChangedAddressMailsTheOldAddressAndTheMethodIsNoLongerOffered(): void
    {
        $this->addConfirmedTotp();
        $this->addConfirmedEmail();
        [$status, $before] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($before));
        static::assertEqualsCanonicalizing(['totp', 'email'], $before['methods'] ?? null);
        $old = $this->userEmail();
        $new = 'new-' . $old;

        $this->changeEmail($new);

        static::assertCount(1, $this->mails);
        $mail = $this->mails[0];
        static::assertCount(1, $mail->getTo());
        static::assertSame($old, $mail->getTo()[0]->getAddress());
        static::assertSame('The e-mail address of your administration account was changed', $mail->getSubject());
        $all = $mail->getSubject() . "\n" . $mail->getTextBody() . "\n" . $mail->getHtmlBody();
        static::assertStringContainsString($this->username, (string) $mail->getTextBody());
        static::assertStringContainsString('Mucki Test Shop', (string) $mail->getTextBody());
        static::assertStringNotContainsString($new, $all, 'the new address is never in the notice');
        static::assertSame($new, $this->currentEmail());

        [$status, $after] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($after));
        static::assertSame(['totp'], $after['methods'] ?? null);
        static::assertNull($after['email_hint'] ?? null);
        static::assertSame(2, $this->countMethods(), 'the method row is not changed');
    }

    public function testUserWithoutEmailMethodGetsNoMail(): void
    {
        $this->addConfirmedTotp();

        $this->changeEmail('new-' . $this->userEmail());

        static::assertSame([], $this->mails);
    }

    public function testUnconfirmedEmailMethodGetsNoMail(): void
    {
        $this->addConfirmedEmail(null, false);

        $this->changeEmail('new-' . $this->userEmail());

        static::assertSame([], $this->mails);
    }

    public function testCaseOnlyChangeSendsNoMailAndTheMethodStaysUsable(): void
    {
        $this->addConfirmedTotp();
        $this->addConfirmedEmail();

        $this->changeEmail(strtoupper($this->userEmail()));

        static::assertSame([], $this->mails);
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertEqualsCanonicalizing(['totp', 'email'], $data['methods'] ?? null);
    }

    public function testUpdateWithoutEmailInPayloadSendsNoMail(): void
    {
        $this->addConfirmedEmail();

        $this->getContainer()->get('user.repository')->update(
            [['id' => $this->userId, 'firstName' => 'Renamed']],
            Context::createDefaultContext()
        );

        static::assertSame([], $this->mails);
    }

    public function testAlreadyUnusableMethodAndChangingBackSendNoFurtherMail(): void
    {
        $this->addConfirmedEmail();
        $old = $this->userEmail();

        $this->changeEmail('first-' . $old);
        $this->changeEmail('second-' . $old);
        static::assertCount(1, $this->mails, 'only the change that invalidated the method is notified');

        $this->changeEmail($old);
        static::assertCount(1, $this->mails, 'changing back makes the method usable again, no mail');
    }

    public function testChangeThroughTheAdminApiIsNotified(): void
    {
        $this->addConfirmedEmail();
        $old = $this->userEmail();

        // Like the administration: another admin with a "user-verified" token (the core demands it for user writes).
        $operator = $this->createUserWithToken(true, [], true);
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', 'Bearer ' . $operator['token']);
        $browser->request(
            'PATCH',
            '/api/user/' . $this->userId,
            [],
            [],
            ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'],
            (string) json_encode(['email' => 'api-' . $old])
        );

        $response = $browser->getResponse();
        static::assertContains($response->getStatusCode(), [200, 204], (string) $response->getContent());
        static::assertSame('api-' . $old, $this->currentEmail());
        static::assertCount(1, $this->mails);
        static::assertSame($old, $this->mails[0]->getTo()[0]->getAddress());
    }

    public function testFailedWriteLeavesNoStaleStateForTheNextWrite(): void
    {
        $this->addConfirmedEmail();
        $failing = true;
        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            PreWriteValidationEvent::class,
            static function (PreWriteValidationEvent $event) use (&$failing): void {
                if ($failing) {
                    $event->getExceptions()->add(new \RuntimeException('rejected by test'));
                }
            }
        );
        try {
            $this->changeEmail('new-' . $this->userEmail());
            static::fail('the write must fail');
        } catch (WriteException) {
        }
        $failing = false;
        static::assertSame($this->userEmail(), $this->currentEmail());
        // Address changed without DAL; the next DAL write of the user must not act on the failed write's state.
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE user SET email = :email WHERE id = :id',
            ['email' => 'sql-' . $this->userEmail(), 'id' => Uuid::fromHexToBytes($this->userId)]
        );

        $this->getContainer()->get('user.repository')->update(
            [['id' => $this->userId, 'firstName' => 'Renamed']],
            Context::createDefaultContext()
        );

        static::assertSame([], $this->mails);
    }

    public function testThrowingMailPipelineDoesNotBlockTheWrite(): void
    {
        $this->addConfirmedEmail();
        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            MailBeforeValidateEvent::class,
            static function (): void {
                throw new \RuntimeException('mailer down');
            },
            100
        );
        $new = 'new-' . $this->userEmail();

        $this->changeEmail($new);

        static::assertSame($new, $this->currentEmail());
        static::assertSame([], $this->mails);
    }

    private function changeEmail(string $email): void
    {
        $this->getContainer()->get('user.repository')->update(
            [['id' => $this->userId, 'email' => $email]],
            Context::createDefaultContext()
        );
    }

    private function currentEmail(): string
    {
        return (string) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT email FROM user WHERE id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function countMethods(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM mucki_admin_2fa_method WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }
}
