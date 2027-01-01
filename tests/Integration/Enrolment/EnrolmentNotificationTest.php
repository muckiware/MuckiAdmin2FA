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
namespace MuckiAdmin2FA\tests\Integration\Enrolment;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Mail\EnrolmentMail;
use MuckiAdmin2FA\Migration\Migration1798801200EnrolmentAudit;
use MuckiAdmin2FA\Migration\Migration1798801260EnrolmentMailTemplate;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Content\MailTemplate\Service\Event\MailBeforeSentEvent;
use Shopware\Core\Content\MailTemplate\Service\Event\MailBeforeValidateEvent;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Test\TestCaseBase\EventDispatcherBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mime\Email;

/**
 * Enrolment audit + notification mail through the real endpoints and the real core MailService (validation,
 * sender resolution, rendering with autoescape, createMail). The finished Email is captured in
 * MailBeforeSentEvent and stopped there, so nothing leaves the test (the notifier then logs "not_sent").
 */
final class EnrolmentNotificationTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use CodeTransportTestBehaviour;
    use EventDispatcherBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    private const NOTIFY_KEY = 'MuckiAdmin2FA.config.notifyOnEnrolment';
    private const SHOP_KEYS = ['core.basicInformation.email' => 'shop-owner@example.test', 'core.basicInformation.shopName' => 'Mucki Test Shop'];

    /** @var list<array{email: Email, refreshTokensAtSend: int}> */
    private array $mails = [];
    /** @var array<string, mixed> */
    private array $originalConfig = [];

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach ([self::NOTIFY_KEY => true] + self::SHOP_KEYS as $key => $value) {
            $this->originalConfig[$key] = $config->get($key);
            $config->set($key, $value);
        }
        // Deterministic template language (en-GB).
        $connection = $this->getContainer()->get(Connection::class);
        $connection->executeStatement(
            'UPDATE user SET locale_id = (SELECT id FROM locale WHERE code = :code) WHERE id = :id',
            ['code' => 'en-GB', 'id' => Uuid::fromHexToBytes($this->userId)]
        );

        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            MailBeforeSentEvent::class,
            function (MailBeforeSentEvent $event): void {
                $this->mails[] = ['email' => $event->getMessage(), 'refreshTokensAtSend' => $this->refreshTokenCount()];
                $event->stopPropagation();
            }
        );
    }

    protected function tearDown(): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach ($this->originalConfig as $key => $value) {
            $config->set($key, $value);
        }
        $this->tearDownTokenEndpoint();
    }

    public function testLoginSetupStoresTheAuditAndMailsTheUserAfterTheTokens(): void
    {
        [$status, $data, $secret, $methodId] = $this->enrolViaLoginSetup();

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        $row = $this->auditRow($methodId);
        static::assertNotNull($row['confirmed_at']);
        static::assertSame('login_setup', $row['confirmed_via']);
        static::assertSame('127.0.0.1', $row['confirmed_ip']);
        static::assertNotSame('', (string) $row['confirmed_user_agent']);

        static::assertCount(1, $this->mails);
        static::assertGreaterThan(0, $this->mails[0]['refreshTokensAtSend'], 'the mail is built only after the tokens were issued');
        $email = $this->mails[0]['email'];
        static::assertSame('shop-owner@example.test', $email->getFrom()[0]->getAddress());
        static::assertSame('Mucki Test Shop', $email->getFrom()[0]->getName());
        static::assertSame($this->userId . '@example.test', $email->getTo()[0]->getAddress());
        static::assertSame('New two-factor method for your administration account', $email->getSubject());
        $text = (string) $email->getTextBody();
        static::assertStringContainsString('Set up via: Setup during login', $text);
        static::assertStringContainsString('IP address: 127.0.0.1', $text);
        static::assertStringContainsString($this->username, $text);

        $everything = $this->allParts($email);
        static::assertStringNotContainsString($secret, $everything, 'the TOTP secret never ends up in the mail');
        foreach ($data['mucki_2fa_recovery_codes'] as $code) {
            static::assertStringNotContainsString($code, $everything);
        }
    }

    public function testProfileSetupRecordsViaProfileAndEscapesTheHtmlPart(): void
    {
        $token = $this->accessToken(true);
        [, $setup] = $this->api('POST', '/me/totp', $token, ['name' => '<b>Phone</b>']);
        $code = $this->totpNow($setup['secret']);

        [$status] = $this->api('POST', '/me/totp/' . $setup['methodId'] . '/confirm', $token, ['code' => $code]);

        static::assertSame(200, $status);
        static::assertSame('profile', $this->auditRow($setup['methodId'])['confirmed_via']);
        static::assertCount(1, $this->mails);
        $email = $this->mails[0]['email'];
        static::assertStringContainsString('Set up via: Profile', (string) $email->getTextBody());
        $html = (string) $email->getHtmlBody();
        static::assertStringContainsString('(&lt;b&gt;Phone&lt;/b&gt;)', $html);
        static::assertStringNotContainsString('<b>Phone</b>', $html);
        static::assertStringNotContainsString($setup['secret'], $this->allParts($email));
        static::assertStringNotContainsString($code, $this->allParts($email));

        [, $me] = $this->api('GET', '/me', $token);
        static::assertSame('profile', $me['methods'][0]['confirmedVia']);
        static::assertSame('127.0.0.1', $me['methods'][0]['confirmedIp']);
        static::assertIsString($me['methods'][0]['confirmedAt']);
    }

    /**
     * Profile e-mail setup end to end: start, code from the recorded code mail, confirm; recovery codes on the first
     * method, audit "profile", one enrolment mail (the code mail goes through the code transport, not MailService).
     */
    public function testProfileEmailSetupEndToEnd(): void
    {
        $transport = $this->recordingCodeTransport();
        $token = $this->accessToken(true);
        $this->enableCodeMails();
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', ['totp', 'email']);
        $config->set(self::CONFIG_PREFIX . 'allowEmailOnly', true);

        [$status, $setup] = $this->api('POST', '/me/email', $token);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertCount(1, $transport->sent);
        static::assertSame($this->userEmail(), $transport->sent[0]->getTo()[0]->getAddress());
        static::assertSame(1, preg_match('/^\s{4}(\d{6})$/m', (string) $transport->sent[0]->getTextBody(), $m));
        static::assertSame([], $this->mails, 'the code mail does not go through MailService');

        [$status, $data] = $this->api('POST', '/me/email/' . $setup['methodId'] . '/confirm', $token, ['code' => $m[1]]);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertCount(10, $data['recoveryCodes']);
        static::assertSame('profile', $this->auditRow($setup['methodId'])['confirmed_via']);
        static::assertCount(1, $this->mails);
        static::assertStringContainsString('Set up via: Profile', (string) $this->mails[0]['email']->getTextBody());
        static::assertStringNotContainsString($m[1], $this->allParts($this->mails[0]['email']));

        [$status, $data] = $this->api('POST', '/me/email/' . $setup['methodId'] . '/confirm', $token, ['code' => $m[1]]);
        static::assertSame(404, $status, 'already confirmed: ' . json_encode($data));
        [, $me] = $this->api('GET', '/me', $token);
        static::assertTrue($me['configured']);
        static::assertSame('email', $me['methods'][0]['type']);
        static::assertTrue($me['methods'][0]['usable']);
    }

    public function testNotificationSwitchedOffStillWritesTheAudit(): void
    {
        $this->getContainer()->get(SystemConfigService::class)->set(self::NOTIFY_KEY, false);

        [$status, , , $methodId] = $this->enrolViaLoginSetup();

        static::assertSame(200, $status);
        static::assertSame([], $this->mails);
        static::assertSame('login_setup', $this->auditRow($methodId)['confirmed_via']);
    }

    /**
     * The audit logger may be decorated (MuckiLog writes to its own file), so the log line
     * `enrolment_mail_failed` is asserted in the unit test EnrolmentNotifierTest instead.
     */
    public function testThrowingMailPipelineDoesNotBreakTheLogin(): void
    {
        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            MailBeforeValidateEvent::class,
            static function (): void {
                throw new \RuntimeException('mailer down');
            },
            100
        );

        [$status, $data] = $this->enrolViaLoginSetup();

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
    }

    public function testMigrationsAreIdempotentAndCreateOneTemplate(): void
    {
        $connection = $this->getContainer()->get(Connection::class);
        (new Migration1798801200EnrolmentAudit())->update($connection);
        (new Migration1798801200EnrolmentAudit())->update($connection);
        (new Migration1798801260EnrolmentMailTemplate())->update($connection);
        (new Migration1798801260EnrolmentMailTemplate())->update($connection);

        $columns = array_column($connection->fetchAllAssociative('SHOW COLUMNS FROM mucki_admin_2fa_method'), 'Type', 'Field');
        static::assertSame('varchar(45)', $columns['confirmed_ip']);
        static::assertSame('varchar(255)', $columns['confirmed_user_agent']);
        static::assertSame('varchar(16)', $columns['confirmed_via']);

        $types = $connection->fetchFirstColumn(
            'SELECT id FROM mail_template_type WHERE technical_name = :name',
            ['name' => Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE]
        );
        static::assertCount(1, $types);
        static::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM mail_template WHERE mail_template_type_id = :id', ['id' => $types[0]]));
        static::assertSame(
            (int) $connection->fetchOne('SELECT COUNT(*) FROM language'),
            (int) $connection->fetchOne(
                'SELECT COUNT(*) FROM mail_template_translation t JOIN mail_template m ON m.id = t.mail_template_id WHERE m.mail_template_type_id = :id',
                ['id' => $types[0]]
            )
        );
    }

    public function testTemplatesRenderInBothLanguagesWithEscapedHtml(): void
    {
        $renderer = $this->getContainer()->get(StringTemplateRenderer::class);
        $data = [
            'eventName' => Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE,
            'firstName' => 'Anna', 'lastName' => 'Admin', 'username' => 'anna',
            'methodType' => 'totp', 'methodName' => '<b>Phone</b>',
            'enrolledAt' => '2027-01-01T10:00:00+00:00', 'enrolledAtUtc' => '2027-01-01 10:00:00',
            'ip' => '203.0.113.7', 'userAgent' => '<script>x</script>', 'via' => 'login_setup',
        ];
        $expected = ['de' => ['Einrichtung bei der Anmeldung', 'Warst Du das nicht?'], 'en' => ['Setup during login', 'This wasn\'t you?']];

        foreach ($expected as $language => [$via, $warning]) {
            $mail = EnrolmentMail::get($language);
            $html = $renderer->render($mail['contentHtml'], $data, Context::createDefaultContext(), true);
            $plain = $renderer->render($mail['contentPlain'], $data, Context::createDefaultContext(), false);
            $subject = $renderer->render($mail['subject'], $data, Context::createDefaultContext(), false);

            static::assertStringContainsString($via, $plain, $language);
            static::assertStringContainsString('203.0.113.7', $html);
            static::assertStringContainsString('2027-01-01 10:00:00 UTC', $plain);
            static::assertMatchesRegularExpression('/\(<b>Phone<\/b>\)\n/', $plain, 'method line ends with a line break');
            $noName = $renderer->render($mail['contentPlain'], ['methodName' => ''] + $data, Context::createDefaultContext(), false);
            static::assertMatchesRegularExpression('/\(TOTP\)\n/', $noName);
            static::assertStringContainsString('&lt;script&gt;', $html, 'values are escaped in the HTML part');
            static::assertStringNotContainsString('<script>', $html);
            static::assertStringContainsString('&lt;b&gt;Phone&lt;/b&gt;', $html);
            static::assertStringContainsString($warning, $html);
            static::assertStringContainsString($warning, $plain);
            static::assertNotSame('', $subject);
        }
    }

    /**
     * @return array{int, array<string, mixed>, string, string} status, token response, TOTP secret, method id
     */
    private function enrolViaLoginSetup(): array
    {
        $this->setConfig('required', 30, 0);
        [$status, $login] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($login));
        [$status, $setup] = $this->api('POST', '/challenge/totp', null, ['challenge' => $login['challenge']]);
        static::assertSame(200, $status, (string) json_encode($setup));

        [$status, $data] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $login['challenge'],
            'method' => 'totp',
            'code' => $this->totpNow($setup['secret']),
            'remember_device' => '0',
        ]);

        return [$status, $data, $setup['secret'], $setup['methodId']];
    }

    private function refreshTokenCount(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM refresh_token WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function allParts(Email $email): string
    {
        return $email->getSubject() . "\n" . $email->getTextBody() . "\n" . $email->getHtmlBody();
    }

    /**
     * @return array<string, mixed>
     */
    private function auditRow(string $methodId): array
    {
        $row = $this->getContainer()->get(Connection::class)->fetchAssociative(
            'SELECT confirmed_at, confirmed_ip, confirmed_user_agent, confirmed_via FROM mucki_admin_2fa_method WHERE id = :id',
            ['id' => Uuid::fromHexToBytes($methodId)]
        );
        static::assertIsArray($row);

        return $row;
    }
}
