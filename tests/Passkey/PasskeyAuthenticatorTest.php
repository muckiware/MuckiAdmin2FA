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

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Passkey\PasskeyAssertion;
use MuckiAdmin2FA\Passkey\PasskeyAuthenticator;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\RelyingParty;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\tests\Support\FakePasskeyVerifier;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryPasskeyStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;

final class PasskeyAuthenticatorTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const OTHER_USER = 'fedcba9876543210fedcba9876543210';
    private const METHOD = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const CREDENTIAL = "\x00cred\xff";
    private const CHALLENGE = 'challenge-32-bytes-challenge-32b';

    private InMemoryPasskeyStorage $passkeys;
    private InMemoryMethodStorage $methods;
    private FakePasskeyVerifier $verifier;
    private RecordingLogger $logger;
    private MutableClock $clock;
    private PasskeyAuthenticator $authenticator;
    private RelyingParty $rp;

    protected function setUp(): void
    {
        $this->passkeys = new InMemoryPasskeyStorage();
        $created = new \DateTimeImmutable('2027-01-01 10:00:00', new \DateTimeZone('UTC'));
        $this->methods = new InMemoryMethodStorage([
            new MethodRecord(self::METHOD, self::USER, 'passkey', 'Laptop', '', $created, null, null, $created),
        ]);
        $this->verifier = new FakePasskeyVerifier();
        $this->logger = new RecordingLogger();
        $this->clock = new MutableClock(new \DateTimeImmutable('2027-01-02 12:00:00.123', new \DateTimeZone('UTC')));
        $this->authenticator = new PasskeyAuthenticator(
            $this->passkeys,
            $this->methods,
            $this->verifier,
            new AuditLogger($this->logger),
            $this->clock,
        );
        $this->rp = new RelyingParty('admin.test', 'https://admin.test');
    }

    public function testUnknownCredentialOnOtherRpId(): void
    {
        $this->storePasskey(0, 'other.test');

        $this->assertReason('unknown_credential', fn () => $this->authenticate($this->assertion()));
        static::assertSame([], $this->verifier->assertionCalls, 'no verification without a stored credential');
    }

    public function testUserHandleMismatch(): void
    {
        $this->storePasskey(0);

        $this->assertReason('user_mismatch', fn () => $this->authenticate($this->assertion((string) hex2bin(self::OTHER_USER))));
        static::assertSame([], $this->verifier->assertionCalls);
    }

    public function testExpectedUserMismatch(): void
    {
        $this->storePasskey(0);

        $this->assertReason('user_mismatch', fn () => $this->authenticate($this->assertion(), self::OTHER_USER));
        static::assertSame([], $this->verifier->assertionCalls);
    }

    public function testVerifierFailurePassesThroughWithoutUpdate(): void
    {
        $this->storePasskey(3);
        $this->verifier->failure = PasskeyException::signature();

        $this->assertReason('signature', fn () => $this->authenticate($this->assertion()));
        static::assertSame(3, $this->passkeys->rows[self::METHOD]->signCount);
        static::assertNull($this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testCounterRegressionRejectedAndAudited(): void
    {
        $this->storePasskey(7);
        $this->verifier->nextCounter = 7;

        $this->assertReason('counter', fn () => $this->authenticate($this->assertion()));
        static::assertTrue($this->logger->has('passkey_counter_mismatch'));
        static::assertSame(7, $this->passkeys->rows[self::METHOD]->signCount);
        static::assertNull($this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testCounterDropToZeroRejected(): void
    {
        $this->storePasskey(7);
        $this->verifier->nextCounter = 0;

        $this->assertReason('counter', fn () => $this->authenticate($this->assertion()));
    }

    public function testZeroCountersAllowed(): void
    {
        $this->storePasskey(0);
        $this->verifier->nextCounter = 0;

        $record = $this->authenticate($this->assertion());

        static::assertSame(0, $record->signCount);
        static::assertFalse($this->logger->has('passkey_counter_mismatch'));
        static::assertEquals($this->clock->now(), $this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testZeroCounterUpdateFalseIsNotACloneSignal(): void
    {
        $this->storePasskey(0);
        $this->verifier->nextCounter = 0;
        $this->passkeys->failNextUpdate = true;

        $record = $this->authenticate($this->assertion());

        static::assertSame(0, $record->signCount);
        static::assertFalse($this->logger->has('passkey_counter_mismatch'));
        static::assertEquals($this->clock->now(), $this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testZeroCounterUpdateFalseWithDeletedRowIsUnknownCredential(): void
    {
        $this->storePasskey(0);
        $this->verifier->nextCounter = 0;
        $this->passkeys->failNextUpdate = true;
        $this->passkeys->deleteOnFailedUpdate = true;

        $this->assertReason('unknown_credential', fn () => $this->authenticate($this->assertion()));
        static::assertNull($this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testLostConditionalUpdateWithCounterRejected(): void
    {
        $this->storePasskey(4);
        $this->verifier->nextCounter = 5;
        $this->passkeys->failNextUpdate = true;

        $this->assertReason('counter', fn () => $this->authenticate($this->assertion()));
        static::assertNull($this->methods->rows[self::METHOD]->lastUsedAt);
    }

    public function testSuccessUpdatesCounterAndLastUsed(): void
    {
        $this->storePasskey(4);
        $this->verifier->nextCounter = 9;

        $record = $this->authenticate($this->assertion(), self::USER);

        static::assertSame(9, $record->signCount);
        static::assertSame(self::METHOD, $record->methodId);
        static::assertEquals($this->clock->now(), $record->updatedAt);
        static::assertSame(9, $this->passkeys->rows[self::METHOD]->signCount);
        static::assertEquals($this->clock->now(), $this->methods->rows[self::METHOD]->lastUsedAt);
        static::assertSame(
            [['rpId' => 'admin.test', 'credentialId' => self::CREDENTIAL, 'publicKey' => 'PEM-KEY', 'challenge' => self::CHALLENGE]],
            $this->verifier->assertionCalls
        );
    }

    public function testSuccessWithoutUserHandle(): void
    {
        $this->storePasskey(0);
        $this->verifier->nextCounter = 1;

        static::assertSame(1, $this->authenticate($this->assertion(null))->signCount);
    }

    private function authenticate(PasskeyAssertion $assertion, ?string $expectedUserId = null): PasskeyRecord
    {
        return $this->authenticator->authenticate($assertion, self::CHALLENGE, $this->rp, $expectedUserId);
    }

    private function assertion(?string $userHandle = 'default'): PasskeyAssertion
    {
        $handle = $userHandle === 'default' ? (string) hex2bin(self::USER) : $userHandle;

        return new PasskeyAssertion(self::CREDENTIAL, '{}', str_repeat("\x00", 37), 'sig', $handle);
    }

    private function storePasskey(int $signCount, string $rpId = 'admin.test'): void
    {
        $created = new \DateTimeImmutable('2027-01-01 10:00:00', new \DateTimeZone('UTC'));
        $this->passkeys->insert(new PasskeyRecord(self::METHOD, self::USER, self::CREDENTIAL, 'PEM-KEY', $rpId, $signCount, null, [], $created));
    }

    private function assertReason(string $reason, callable $call): void
    {
        try {
            $call();
            static::fail('expected PasskeyException ' . $reason);
        } catch (PasskeyException $e) {
            static::assertSame($reason, $e->reason);
            static::assertStringNotContainsString(self::CHALLENGE, $e->getMessage());
        }
    }
}
