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
namespace MuckiAdmin2FA\tests\Audit;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Core\Defaults;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class AuditLoggerTest extends TestCase
{
    public function testMessageFormatAndContext(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with(
                '[MuckiAdmin2FA] factor_failed user=admin method=totp ip=10.0.0.1',
                ['muwa', 'admin2fa']
            );

        (new AuditLogger($logger))->log(
            AuditEvent::FactorFailed,
            ['user' => 'admin', 'method' => 'totp', 'ip' => '10.0.0.1']
        );
    }

    public function testContextIsDefaultLoggerConfig(): void
    {
        $this->assertSame(['muwa', 'admin2fa'], Defaults::DEFAULT_LOGGER_CONFIG);
    }

    public function testEmptyFieldsYieldsBareMessage(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('info')
            ->with('[MuckiAdmin2FA] method_added', ['muwa', 'admin2fa']);

        (new AuditLogger($logger))->log(AuditEvent::MethodAdded);
    }

    /**
     * @return iterable<string, array{AuditEvent, string, string}>
     */
    public static function levelProvider(): iterable
    {
        $info = ['MethodAdded' => 'method_added', 'MethodRemoved' => 'method_removed',
            'FactorSucceeded' => 'factor_succeeded', 'DeviceRemembered' => 'device_remembered',
            'DeviceRevoked' => 'device_revoked', 'MethodEnrolled' => 'method_enrolled',
            'EnrolmentMailSent' => 'enrolment_mail_sent', 'EnrolmentMailSkipped' => 'enrolment_mail_skipped',
            'EmailCodeSent' => 'email_code_sent', 'EmailMethodInvalidated' => 'email_method_invalidated',
            'PasskeyLogin' => 'passkey_login', 'PasskeyVerified' => 'passkey_verified'];
        $warning = ['FactorFailed' => 'factor_failed', 'ChallengeExhausted' => 'challenge_exhausted',
            'UserLockedOut' => 'user_locked_out', 'RecoveryCodeUsed' => 'recovery_code_used',
            'RecoveryCodesRegenerated' => 'recovery_codes_regenerated', 'Reset' => 'reset',
            'ExemptChanged' => 'exempt_changed', 'EmailCodeThrottled' => 'email_code_throttled',
            'EmailDeliveryDisabled' => 'email_delivery_disabled', 'PasskeyLoginFailed' => 'passkey_login_failed'];
        $error = ['SecretUndecryptable' => 'secret_undecryptable', 'TechnicalError' => 'technical_error',
            'EnrolmentMailFailed' => 'enrolment_mail_failed', 'EmailCodeFailed' => 'email_code_failed',
            'EmailChangeMailFailed' => 'email_change_mail_failed', 'PasskeyCounterMismatch' => 'passkey_counter_mismatch'];

        foreach (['info' => $info, 'warning' => $warning, 'error' => $error] as $level => $cases) {
            foreach ($cases as $name => $value) {
                yield $name => [constant(AuditEvent::class . '::' . $name), $level, $value];
            }
        }
    }

    #[DataProvider('levelProvider')]
    public function testLevelsPerEvent(AuditEvent $event, string $level, string $value): void
    {
        $this->assertSame($level, $event->level());
        $this->assertSame($value, $event->value);

        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method($level)
            ->with('[MuckiAdmin2FA] ' . $value, ['muwa', 'admin2fa']);

        (new AuditLogger($logger))->log($event);
    }

    public function testAllCasesAreCovered(): void
    {
        $this->assertCount(28, AuditEvent::cases());
        $this->assertCount(28, iterator_to_array(self::levelProvider()));
    }

    public function testLoggerExceptionIsSwallowed(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->method('warning')->willThrowException(new \RuntimeException('boom'));

        (new AuditLogger($logger))->log(AuditEvent::FactorFailed, ['user' => 'admin']);

        $this->addToAssertionCount(1);
    }

    public function testValuesAreSanitised(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with(
                '[MuckiAdmin2FA] factor_failed user="john doe" ua="a\nb c" q="say \"hi\" x" plain=ok cr=a\nb',
                ['muwa', 'admin2fa']
            );

        (new AuditLogger($logger))->log(AuditEvent::FactorFailed, [
            'user' => 'john doe',
            'ua' => "a\r\nb c",
            'q' => 'say "hi" x',
            'plain' => 'ok',
            'cr' => "a\rb",
        ]);
    }

    public function testUnstringableValueDoesNotThrow(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $fields = ['user' => new \stdClass()];
        /** @var array<string, string> $fields */
        (new AuditLogger($logger))->log(AuditEvent::FactorFailed, $fields);

        $this->addToAssertionCount(1);
    }

    public function testBackslashIsEscaped(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with('[MuckiAdmin2FA] factor_failed key=a\\\\nb', ['muwa', 'admin2fa']);

        (new AuditLogger($logger))->log(AuditEvent::FactorFailed, ['key' => 'a\nb']);
    }

    public function testEmptyValue(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('warning')
            ->with('[MuckiAdmin2FA] factor_failed user=""', ['muwa', 'admin2fa']);

        (new AuditLogger($logger))->log(AuditEvent::FactorFailed, ['user' => '']);
    }
}
