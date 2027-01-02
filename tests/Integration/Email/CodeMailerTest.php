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
namespace MuckiAdmin2FA\tests\Integration\Email;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Email\CodeMailer;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Email\CodeMailResult;
use MuckiAdmin2FA\Email\CodeTransport;
use MuckiAdmin2FA\Email\MailTransport;
use MuckiAdmin2FA\Enrolment\DbalEnrolmentMailSource;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\Email\TwoFactorCodeEmail;
use MuckiAdmin2FA\Migration\Migration1798887660EmailMailTemplates as Templates;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use Shopware\Core\Content\Mail\Transport\MailerTransportLoader;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mailer\Event\FailedMessageEvent;
use Symfony\Component\Mime\Email;

/**
 * Code mail with the real container: templates from the migration, real renderer, the real event dispatcher with the
 * core FailedMessageSubscriber. Nothing is delivered: the transport is replaced by a recording fake (set before its
 * first use, see CodeTransportTestBehaviour), and the failure path is exercised by dispatching FailedMessageEvent
 * directly.
 */
final class CodeMailerTest extends TestCase
{
    use CodeTransportTestBehaviour;
    use IntegrationTestBehaviour;

    private const CONFIG = [
        'core.basicInformation.email' => 'shop-owner@example.test',
        'core.basicInformation.shopName' => 'Mucki Test Shop',
        'core.mailerSettings.deliveryAddress' => 'audit@example.test',
        'core.mailerSettings.disableDelivery' => false,
        'core.staging' => false,
        // Empty: MailerTransportLoader::fromString then builds the transport from the DSN it gets.
        'core.mailerSettings.emailAgent' => '',
    ];

    private RecordingCodeTransport $transport;
    /** @var array<string, mixed> */
    private array $originalConfig = [];

    protected function setUp(): void
    {
        $this->transport = $this->recordingCodeTransport();

        $config = static::getContainer()->get(SystemConfigService::class);
        foreach (self::CONFIG as $key => $value) {
            $this->originalConfig[$key] = $config->get($key);
            $config->set($key, $value);
        }
    }

    protected function tearDown(): void
    {
        $config = static::getContainer()->get(SystemConfigService::class);
        foreach ($this->originalConfig as $key => $value) {
            $config->set($key, $value);
        }
    }

    public function testFailedCodeMailIsNotWrittenToTheCoreMailLog(): void
    {
        $before = $this->failedMailRows();
        $email = (new TwoFactorCodeEmail())->from('shop-owner@example.test')->to('x@example.org')
            ->subject('Code')->text('Your code: 123456')->html('<p>123456</p>');

        static::getContainer()->get('event_dispatcher')
            ->dispatch(new FailedMessageEvent($email, new \RuntimeException('smtp down')));

        static::assertSame($before, $this->failedMailRows());
        static::assertSame(0, $this->logRowsContaining('123456'));
        static::assertSame(0, $this->logRowsContaining('x@example.org'));
    }

    public function testFailedOtherMailIsStillLoggedByTheCore(): void
    {
        $before = $this->failedMailRows();
        $address = Uuid::randomHex() . '@example.org';
        $email = (new Email())->from('shop-owner@example.test')->to($address)->subject('Order')->text('Hello');

        static::getContainer()->get('event_dispatcher')
            ->dispatch(new FailedMessageEvent($email, new \RuntimeException('smtp down')));

        static::assertSame($before + 1, $this->failedMailRows());
        static::assertSame(1, $this->logRowsContaining($address));
    }

    public function testBothTemplateTypesExistInGermanAndEnglish(): void
    {
        foreach ([Templates::EMAIL_CODE_TYPE, Templates::EMAIL_CHANGED_TYPE] as $type) {
            $subjects = static::getContainer()->get(Connection::class)->fetchAllKeyValue(
                'SELECT `locale`.`code`, `mail_template_translation`.`subject` FROM `mail_template_translation`
                 JOIN `mail_template` ON `mail_template`.`id` = `mail_template_translation`.`mail_template_id`
                 JOIN `mail_template_type` ON `mail_template_type`.`id` = `mail_template`.`mail_template_type_id`
                 JOIN `language` ON `language`.`id` = `mail_template_translation`.`language_id`
                 JOIN `locale` ON `locale`.`id` = `language`.`locale_id`
                 WHERE `mail_template_type`.`technical_name` = :type',
                ['type' => $type]
            );
            static::assertNotEmpty($subjects['de-DE'] ?? null, $type . ' de-DE');
            static::assertNotEmpty($subjects['en-GB'] ?? null, $type . ' en-GB');
        }
    }

    public function testRendersTheGermanTemplateAndHandsItToTheTransport(): void
    {
        $userId = $this->createUser('de-DE', '<b>Anna</b>');

        $result = static::getContainer()->get(CodeMailer::class)->send($userId, '654321', 10);

        static::assertSame(CodeMailResult::Sent, $result);
        static::assertCount(1, $this->transport->sent);
        $email = $this->transport->sent[0];
        static::assertInstanceOf(TwoFactorCodeEmail::class, $email);
        static::assertSame('Dein Anmeldecode für Mucki Test Shop', $email->getSubject());
        static::assertSame($userId . '@example.test', $email->getTo()[0]->getAddress());
        static::assertSame([], $email->getBcc());
        static::assertSame('shop-owner@example.test', $email->getFrom()[0]->getAddress());
        static::assertSame('Mucki Test Shop', $email->getFrom()[0]->getName());
        $html = (string) $email->getHtmlBody();
        $text = (string) $email->getTextBody();
        static::assertStringContainsString('654321', $html);
        static::assertStringContainsString('654321', $text);
        static::assertStringContainsString('gültig für 10 Minuten', $text);
        static::assertStringContainsString('&lt;b&gt;Anna&lt;/b&gt;', $html);
        static::assertStringNotContainsString('<b>Anna</b>', $html);
        static::assertStringContainsString('<b>Anna</b>', $text);
    }

    public function testRendersTheEnglishTemplateForEnglishUsers(): void
    {
        $userId = $this->createUser('en-GB', 'Anna');

        static::getContainer()->get(CodeMailer::class)->send($userId, '654321', 10);

        static::assertSame('Your sign-in code for Mucki Test Shop', $this->transport->sent[0]->getSubject());
        static::assertStringContainsString('valid for 10 minutes', (string) $this->transport->sent[0]->getTextBody());
    }

    public function testDisabledDeliveryNeverReachesTheTransport(): void
    {
        $userId = $this->createUser('en-GB', 'Anna');
        static::getContainer()->get(SystemConfigService::class)->set('core.mailerSettings.disableDelivery', true);

        $result = static::getContainer()->get(CodeMailer::class)->send($userId, '654321', 10);

        static::assertSame(CodeMailResult::Disabled, $result);
        static::assertSame([], $this->transport->sent);
    }

    /**
     * Real failure path: the transport comes from the core MailerTransportLoader (which builds "mailer.transports"),
     * so it fires FailedMessageEvent on the application's event dispatcher; port 1 on localhost refuses at once.
     */
    public function testUnreachableSmtpServerFailsAndLeavesNoTraceInTheCoreMailLog(): void
    {
        $userId = $this->createUser('en-GB', 'Anna');
        $before = $this->failedMailRows();
        $loader = static::getContainer()->get(MailerTransportLoader::class);
        $logger = new RecordingLogger();

        $result = $this->codeMailer(
            new MailTransport(static fn () => $loader->fromString('smtp://127.0.0.1:1')),
            $logger
        )->send($userId, '918273', 10);

        static::assertSame(CodeMailResult::Failed, $result);
        static::assertTrue($logger->has('email_code_failed user=' . $userId . ' reason='));
        static::assertSame($before, $this->failedMailRows());
        static::assertSame(0, $this->logRowsContaining('918273'));
        static::assertSame(0, $this->logRowsContaining($userId . '@example.test'));
    }

    public function testTheTestEnvironmentBindsTheRecordingTransport(): void
    {
        static::assertInstanceOf(RecordingCodeTransport::class, static::getContainer()->get(CodeTransport::class));
    }

    private function codeMailer(CodeTransport $transport, RecordingLogger $logger): CodeMailer
    {
        $container = static::getContainer();
        $config = $container->get(SystemConfigService::class);

        return new CodeMailer(
            $transport,
            new DbalEnrolmentMailSource($container->get(Connection::class)),
            $container->get(StringTemplateRenderer::class),
            $config,
            new Settings($config),
            new AuditLogger($logger),
        );
    }

    private function createUser(string $localeCode, string $firstName): string
    {
        $connection = static::getContainer()->get(Connection::class);
        $localeId = $connection->fetchOne('SELECT `id` FROM `locale` WHERE `code` = :code', ['code' => $localeCode]);
        static::assertIsString($localeId);
        $id = Uuid::randomHex();
        static::getContainer()->get('user.repository')->create([[
            'id' => $id,
            'username' => 'mucki2fa_mail_' . $id,
            'password' => 'shopware-test-1234',
            'firstName' => $firstName,
            'lastName' => 'Admin',
            'email' => $id . '@example.test',
            'localeId' => Uuid::fromBytesToHex($localeId),
            'admin' => true,
        ]], Context::createDefaultContext());
        // The DAL strips tags from names; write the raw value to prove the HTML part escapes it.
        $connection->executeStatement(
            'UPDATE `user` SET `first_name` = :name WHERE `id` = :id',
            ['name' => $firstName, 'id' => Uuid::fromHexToBytes($id)]
        );

        return $id;
    }

    private function failedMailRows(): int
    {
        return (int) static::getContainer()->get(Connection::class)->fetchOne(
            "SELECT COUNT(*) FROM `log_entry` WHERE `message` = 'mail.message.failed'"
        );
    }

    private function logRowsContaining(string $needle): int
    {
        return (int) static::getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM `log_entry` WHERE `context` LIKE :needle OR `extra` LIKE :needle',
            ['needle' => '%' . $needle . '%']
        );
    }
}
