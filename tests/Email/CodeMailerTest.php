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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Email\CodeMailer;
use MuckiAdmin2FA\Email\CodeMailResult;
use MuckiAdmin2FA\Email\CodeTransport;
use MuckiAdmin2FA\Email\MailTransport;
use MuckiAdmin2FA\Email\TwoFactorCodeEmail;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryEnrolmentMailSource;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Twig\Environment;
use Twig\Loader\ArrayLoader;

/**
 * CodeMailer with the real core StringTemplateRenderer (strict variables, autoescape only in the HTML part),
 * a recording transport and the in-memory mail source.
 */
final class CodeMailerTest extends TestCase
{
    private const USER = '0190a7e2c3b47a1e9d2f3c4b5a6d7e8f';
    private const EMAIL = 'anna@example.test';
    private const CODE = '482915';

    private InMemoryEnrolmentMailSource $source;
    private RecordingCodeTransport $transport;
    private RecordingLogger $logger;
    /** @var array<string, mixed> */
    private array $config = [];

    protected function setUp(): void
    {
        $this->source = new InMemoryEnrolmentMailSource();
        $this->source->recipients[self::USER] = new EnrolmentRecipient(self::EMAIL, 'Anna', 'Admin', 'anna', 'de-DE');
        $this->source->template = new EnrolmentMailTemplate(
            'Code für {{ shopName }}',
            '<p>{{ firstName }} {{ lastName }}: <strong>{{ code }}</strong> ({{ validMinutes }})</p>',
            "{{ firstName }} {{ lastName }} {{ username }}\nCode {{ code }} {{ validMinutes }} {{ shopName }}",
            'Template sender',
        );
        $this->transport = new RecordingCodeTransport();
        $this->logger = new RecordingLogger();
        $this->config = [
            'core.basicInformation.email' => 'shop@example.test',
            'core.basicInformation.shopName' => 'Demo Shop',
            'core.mailerSettings.deliveryAddress' => 'audit@example.test',
        ];
    }

    public function testSendsTheRenderedCodeMailOnlyToTheUser(): void
    {
        $result = $this->mailer()->send(self::USER, self::CODE, 10);

        static::assertSame(CodeMailResult::Sent, $result);
        static::assertCount(1, $this->transport->sent);
        $email = $this->transport->sent[0];
        static::assertInstanceOf(TwoFactorCodeEmail::class, $email);
        static::assertCount(1, $email->getTo());
        static::assertSame(self::EMAIL, $email->getTo()[0]->getAddress());
        static::assertSame('Anna Admin', $email->getTo()[0]->getName());
        static::assertSame([], $email->getBcc(), 'no copy to core.mailerSettings.deliveryAddress');
        static::assertSame([], $email->getCc());
        static::assertSame('shop@example.test', $email->getFrom()[0]->getAddress());
        static::assertSame('Demo Shop', $email->getFrom()[0]->getName());
        static::assertSame('Code für Demo Shop', $email->getSubject());
        static::assertStringContainsString('<strong>' . self::CODE . '</strong> (10)', (string) $email->getHtmlBody());
        static::assertSame("Anna Admin anna\nCode " . self::CODE . ' 10 Demo Shop', (string) $email->getTextBody());
        static::assertSame(['de-DE'], $this->source->requestedLocales);
        static::assertSame(['mucki_admin_2fa.email_code'], $this->source->requestedTypes);
        static::assertSame([], $this->logger->lines, 'the caller logs email_code_sent');
    }

    public function testHtmlPartIsEscapedAndPlainPartIsNot(): void
    {
        $this->source->recipients[self::USER] = new EnrolmentRecipient(
            self::EMAIL,
            '<b>Anna</b>',
            'Admin',
            'anna',
            null
        );

        $this->mailer()->send(self::USER, self::CODE, 10);

        $email = $this->transport->sent[0];
        static::assertStringContainsString('&lt;b&gt;Anna&lt;/b&gt;', (string) $email->getHtmlBody());
        static::assertStringNotContainsString('<b>Anna</b>', (string) $email->getHtmlBody());
        static::assertStringStartsWith('<b>Anna</b> Admin', (string) $email->getTextBody());
        static::assertSame([null], $this->source->requestedLocales);
    }

    public function testFallsBackToSenderAddressAndTemplateSenderName(): void
    {
        $this->config = ['core.mailerSettings.senderAddress' => 'mailer@example.test'];

        static::assertSame(CodeMailResult::Sent, $this->mailer()->send(self::USER, self::CODE, 10));

        $from = $this->transport->sent[0]->getFrom()[0];
        static::assertSame('mailer@example.test', $from->getAddress());
        static::assertSame('Template sender', $from->getName());
        static::assertSame('Code für Template sender', $this->transport->sent[0]->getSubject());
    }

    public function testWithoutSenderAddressNothingIsSent(): void
    {
        $this->config = [];

        static::assertSame(CodeMailResult::Failed, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logged('error', 'email_code_failed', 'no_sender'));
    }

    public function testDisabledDeliverySendsNothing(): void
    {
        $this->config['core.mailerSettings.disableDelivery'] = true;

        static::assertSame(CodeMailResult::Disabled, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logged('warning', 'email_delivery_disabled', 'disable_delivery'));
    }

    public function testStagingModeSendsNothing(): void
    {
        $this->config['core.staging'] = true;

        static::assertSame(CodeMailResult::Disabled, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logged('warning', 'email_delivery_disabled', 'staging'));
    }

    public function testUserWithoutEmailIsNoRecipient(): void
    {
        $this->source->recipients[self::USER] = new EnrolmentRecipient('  ', 'Anna', 'Admin', 'anna', 'de-DE');

        static::assertSame(CodeMailResult::NoRecipient, $this->mailer()->send(self::USER, self::CODE, 10));
        $unknownUser = '0190a7e2c3b47a1e9d2f3c4b5a6d7eff';
        static::assertSame(CodeMailResult::NoRecipient, $this->mailer()->send($unknownUser, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logger->has('email_code_failed user=' . self::USER . ' reason=no_recipient'));
    }

    public function testMissingTemplateIsNoTemplate(): void
    {
        $this->source->template = null;

        static::assertSame(CodeMailResult::NoTemplate, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logged('error', 'email_code_failed', 'no_template'));
    }

    public function testTransportFailureIsLoggedWithoutCodeOrAddress(): void
    {
        $this->transport->failure = new \RuntimeException('SMTP rejected ' . self::EMAIL . ' with ' . self::CODE);

        static::assertSame(CodeMailResult::Failed, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertTrue($this->logged('error', 'email_code_failed', 'RuntimeException'));
        $log = implode("\n", $this->logger->lines);
        static::assertStringNotContainsString(self::CODE, $log);
        static::assertStringNotContainsString(self::EMAIL, $log);
    }

    public function testUnknownTemplateVariableFailsInsteadOfSendingAnIncompleteMail(): void
    {
        $this->source->template = new EnrolmentMailTemplate(
            '{{ undefinedVariable }}',
            '{{ code }}',
            '{{ code }}',
            null
        );

        static::assertSame(CodeMailResult::Failed, $this->mailer()->send(self::USER, self::CODE, 10));

        static::assertSame([], $this->transport->sent);
        static::assertTrue($this->logger->has('email_code_failed user=' . self::USER . ' reason='));
    }

    public function testBrokenMailerConfigurationFailsOnlyTheSend(): void
    {
        $transport = new MailTransport(static function (): TransportInterface {
            throw new \InvalidArgumentException('invalid emailAgent ' . self::EMAIL);
        });

        static::assertSame(CodeMailResult::Failed, $this->mailer($transport)->send(self::USER, self::CODE, 10));

        static::assertTrue($this->logged('error', 'email_code_failed', 'InvalidArgumentException'));
        static::assertStringNotContainsString(self::EMAIL, implode("\n", $this->logger->lines));
    }

    private function logged(string $level, string $event, string $reason): bool
    {
        return $this->logger->has(
            $level . ': [MuckiAdmin2FA] ' . $event . ' user=' . self::USER . ' reason=' . $reason
        );
    }

    private function mailer(?CodeTransport $transport = null): CodeMailer
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(fn (string $key): mixed => $this->config[$key] ?? null);
        $renderer = new StringTemplateRenderer(
            new Environment(new ArrayLoader()),
            sys_get_temp_dir() . '/mucki-admin-2fa-unit-twig'
        );

        return new CodeMailer(
            $transport ?? $this->transport,
            $this->source,
            $renderer,
            $config,
            new Settings($config),
            new AuditLogger($this->logger),
        );
    }
}
