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
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\EmailAddress;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserDirectory;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;

final class UsableMethodsTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const SECRET = 'unit-test-app-secret-unit-test-app-secret-0123456789';

    private InMemoryMethodStorage $methods;
    private InMemoryUserDirectory $users;
    private RecordingLogger $logger;
    private SecretEncryptor $encryptor;
    private UsableMethods $usable;

    protected function setUp(): void
    {
        $this->methods = new InMemoryMethodStorage();
        $this->users = new InMemoryUserDirectory();
        $this->logger = new RecordingLogger();
        $this->encryptor = new SecretEncryptor(self::SECRET);
        $this->usable = new UsableMethods(
            $this->methods,
            $this->users,
            $this->encryptor,
            new AuditLogger($this->logger),
            self::SECRET,
        );
    }

    private function record(string $id, string $type, string $secret): MethodRecord
    {
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));

        return new MethodRecord($id, self::USER, $type, null, $secret, $t, null, null, $t);
    }

    private function emailMethod(string $address): MethodRecord
    {
        return $this->record('e1', 'email', $this->encryptor->encrypt(EmailAddress::fingerprint($address, self::SECRET)));
    }

    private function user(?string $email): void
    {
        $this->users->add(new UserInfo(self::USER, 'anna', $email, false));
    }

    public function testTotpIsAlwaysUsableEvenWithoutAddress(): void
    {
        $this->user(null);
        $this->methods->insert($this->record('t1', 'totp', 'irrelevant'));

        static::assertSame(['t1'], array_map(static fn (MethodRecord $m): string => $m->id, $this->usable->list(self::USER)));
    }

    public function testEmailMethodIsUsableWithMatchingAddressIgnoringCaseAndWhitespace(): void
    {
        $this->user('  Anna@Example.TEST ');
        $this->methods->insert($this->emailMethod('anna@example.test'));

        static::assertCount(1, $this->usable->list(self::USER));
    }

    public function testEmailMethodIsUnusableAfterAddressChange(): void
    {
        $this->user('other@example.test');
        $this->methods->insert($this->emailMethod('anna@example.test'));

        static::assertSame([], $this->usable->list(self::USER));
    }

    public function testEmailMethodIsUnusableWithoutAddressOrUser(): void
    {
        $m = $this->emailMethod('anna@example.test');
        static::assertFalse($this->usable->isUsable($m, null));
        static::assertFalse($this->usable->isUsable($m, '   '));

        $this->methods->insert($m);
        static::assertSame([], $this->usable->list(self::USER), 'unknown user');
        $this->user(null);
        static::assertSame([], $this->usable->list(self::USER));
    }

    public function testUndecryptableSecretIsUnusableAndAudited(): void
    {
        $this->user('anna@example.test');
        $this->methods->insert($this->record('e1', 'email', 'v1:garbage'));

        static::assertSame([], $this->usable->list(self::USER));
        static::assertTrue($this->logger->has('secret_undecryptable'));
        static::assertFalse($this->logger->has('anna@example.test'));
    }

    /**
     * R26: an undecryptable binding (APP_SECRET changed) counts as configured (the login keeps the challenge) but is
     * never offered or verifiable; an address change makes the method neither usable nor configured.
     */
    public function testUndecryptableEmailMethodIsConfiguredButNotUsable(): void
    {
        $this->user('anna@example.test');
        $this->methods->insert($this->record('e1', 'email', 'v1:garbage'));

        static::assertSame([], $this->usable->list(self::USER));
        static::assertSame(['e1'], array_map(static fn (MethodRecord $m): string => $m->id, $this->usable->configured(self::USER)));
    }

    public function testAddressChangedEmailMethodIsNotConfigured(): void
    {
        $this->user('other@example.test');
        $this->methods->insert($this->emailMethod('anna@example.test'));
        $this->methods->insert($this->record('t1', 'totp', 'irrelevant'));

        static::assertSame(['t1'], array_map(static fn (MethodRecord $m): string => $m->id, $this->usable->configured(self::USER)));
    }

    public function testUndecryptableIsLoggedWithTheTypeOncePerMethodUntilReset(): void
    {
        $this->user('anna@example.test');
        $this->methods->insert($this->record('e1', 'email', 'v1:garbage'));

        $this->usable->list(self::USER);
        $this->usable->configured(self::USER);
        $lines = $this->undecryptableLines();
        static::assertCount(1, $lines);
        static::assertStringContainsString('method=email', $lines[0]);
        static::assertStringNotContainsString('method=e1', $lines[0]);

        $this->usable->reset();
        $this->usable->list(self::USER);
        static::assertCount(2, $this->undecryptableLines());
    }

    /**
     * @return list<string>
     */
    private function undecryptableLines(): array
    {
        return array_values(array_filter(
            $this->logger->lines,
            static fn (string $line): bool => str_contains($line, 'secret_undecryptable')
        ));
    }

    public function testUnconfirmedMethodsAreNotListed(): void
    {
        $this->user('anna@example.test');
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $this->methods->insert(new MethodRecord('t2', self::USER, 'totp', null, 'x', null, null, null, $t));

        static::assertSame([], $this->usable->list(self::USER));
    }

    public function testBindingIsUsableOnlyForTheSameNormalisedAddress(): void
    {
        $binding = $this->usable->binding(' Anna@Example.test');
        $method = $this->record('e2', 'email', $binding);

        static::assertStringNotContainsString('anna', strtolower($binding));
        static::assertTrue($this->usable->isUsable($method, 'anna@example.test'));
        static::assertFalse($this->usable->isUsable($method, 'other@example.test'));
    }
}
