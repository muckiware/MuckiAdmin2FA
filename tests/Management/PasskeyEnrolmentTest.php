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
namespace MuckiAdmin2FA\tests\Management;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\PasskeyRegistration;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\tests\Support\ManagementTestBehaviour;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Passkey registration in the profile (start, confirm, rename) and its part of the status.
 */
final class PasskeyEnrolmentTest extends TestCase
{
    use ManagementTestBehaviour;

    private int $credentialCounter = 0;

    protected function setUp(): void
    {
        $this->setUpManagement();
        $this->enabled = [MethodType::Totp, MethodType::Passkey];
        $this->email->httpsRequest('admin.test');
    }

    private static function profile(): EnrolmentContext
    {
        return new EnrolmentContext(EnrolmentContext::VIA_PROFILE, '192.0.2.10', 'UnitBrowser');
    }

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array<string, mixed>
     */
    private function input(array $overrides = []): array
    {
        return array_merge([
            'name' => 'Laptop',
            'client_data_json' => Base64Url::encode('{"type":"webauthn.create"}'),
            'attestation_object' => Base64Url::encode("\xa0"),
            'transports' => ['internal', 'hybrid'],
        ], $overrides);
    }

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array{recoveryCodes: list<string>}
     */
    private function register(array $overrides = []): array
    {
        $this->passkeyVerifier->registration = new PasskeyRegistration('cred-' . ++$this->credentialCounter, 'PEM', 0, null);
        $start = $this->passkeyEnrolment->start(self::USER);

        return $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input($overrides), self::profile());
    }

    private function addPasskey(string $id, string $rpId): void
    {
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord($id, self::USER, 'passkey', 'Key ' . $id, '', $now, null, null, $now));
        $this->email->passkeys->insert(new PasskeyRecord($id, self::USER, 'cred-' . $id, 'PEM', $rpId, 0, null, [], $now));
    }

    private function assertRefused(string $code, callable $call): void
    {
        try {
            $call();
            static::fail('expected ' . $code);
        } catch (ManagementException $e) {
            static::assertSame($code, $e->getErrorCode());
        }
    }

    /**
     * @return list<MethodRecord>
     */
    private function pendingPasskeys(): array
    {
        return array_values(array_filter(
            $this->methods->listUnconfirmed(self::USER),
            static fn (MethodRecord $m): bool => $m->type === 'passkey'
        ));
    }

    public function testStartStoresTheChallengeInAPendingRowAndReturnsCreationOptions(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);

        $pending = $this->pendingPasskeys();
        static::assertCount(1, $pending);
        static::assertSame($start['id'], $pending[0]->id);
        $challenge = Base64Url::decode($pending[0]->secret);
        static::assertNotNull($challenge);
        static::assertSame(32, strlen($challenge));
        $call = $this->passkeyVerifier->creationCalls[0];
        static::assertSame('admin.test', $call['rpId']);
        static::assertSame(hex2bin(self::USER), $call['userHandle']);
        static::assertSame('jane', $call['userName']);
        static::assertSame($challenge, $call['challenge']);
        static::assertSame(['rp' => ['id' => 'admin.test'], 'challenge' => $challenge], $start['publicKey']);
    }

    public function testStartExcludesOnlyTheUsersPasskeysOfThisHost(): void
    {
        $this->addPasskey('p1', 'admin.test');
        $this->addPasskey('p2', 'staging.test');

        $this->passkeyEnrolment->start(self::USER);

        static::assertSame(['cred-p1'], $this->passkeyVerifier->creationCalls[0]['exclude']);
    }

    public function testStartTwiceLeavesOnePendingRow(): void
    {
        $this->passkeyEnrolment->start(self::USER);
        $second = $this->passkeyEnrolment->start(self::USER);

        $pending = $this->pendingPasskeys();
        static::assertCount(1, $pending);
        static::assertSame($second['id'], $pending[0]->id);
    }

    public function testWithoutHttpsRequestIsUnavailable(): void
    {
        $this->email->requests->pop();

        $this->assertRefused(ManagementException::CODE_PASSKEY_UNAVAILABLE, fn () => $this->passkeyEnrolment->start(self::USER));
        static::assertSame([], $this->pendingPasskeys());
    }

    public function testLimitOfTenPasskeys(): void
    {
        for ($i = 0; $i < Defaults::PASSKEY_MAX_PER_USER; ++$i) {
            $this->addPasskey('p' . $i, $i % 2 === 0 ? 'admin.test' : 'other.test');
        }

        $this->assertRefused(ManagementException::CODE_PASSKEY_LIMIT, fn () => $this->passkeyEnrolment->start(self::USER));
        static::assertSame([], $this->pendingPasskeys());
    }

    public function testGateOffIsMethodNotAllowedAtStartAndConfirm(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);
        $this->enabled = [MethodType::Totp];

        $this->assertRefused(ManagementException::CODE_METHOD_NOT_ALLOWED, fn () => $this->passkeyEnrolment->start(self::USER));
        $this->assertRefused(
            ManagementException::CODE_METHOD_NOT_ALLOWED,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile())
        );
        static::assertSame([], $this->email->passkeys->rows);
    }

    public function testPendingOlderThan300SecondsIsInvalidInput(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);
        $this->clock->current = $this->clock->current->modify('+' . (Defaults::PASSKEY_PENDING_TTL_SECONDS + 1) . ' seconds');

        $this->assertRefused(
            ManagementException::CODE_INVALID_INPUT,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile())
        );
        static::assertSame([], $this->passkeyVerifier->registrationCalls);
    }

    public function testUnknownPendingRowIsInvalidInput(): void
    {
        $this->assertRefused(
            ManagementException::CODE_INVALID_INPUT,
            fn () => $this->passkeyEnrolment->confirm(self::USER, str_repeat('f', 32), $this->input(), self::profile())
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidNameProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'blank' => ['   '];
        yield '65 chars' => [str_repeat('a', 65)];
    }

    #[DataProvider('invalidNameProvider')]
    public function testInvalidNameIsInvalidInput(string $name): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);

        $this->assertRefused(
            ManagementException::CODE_INVALID_INPUT,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(['name' => $name]), self::profile())
        );
        static::assertCount(1, $this->pendingPasskeys(), 'a refused confirm keeps the setup');
    }

    public function testVerifierFailureIsPasskeyInvalid(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);
        $this->passkeyVerifier->failure = PasskeyException::signature();

        $this->assertRefused(
            ManagementException::CODE_PASSKEY_INVALID,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile())
        );
        static::assertSame([], $this->email->passkeys->rows);
    }

    public function testUndecodableFieldsArePasskeyInvalid(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);

        $this->assertRefused(
            ManagementException::CODE_PASSKEY_INVALID,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(['client_data_json' => '***']), self::profile())
        );
        static::assertSame([], $this->passkeyVerifier->registrationCalls);
    }

    public function testConfirmStoresThePasskeyAndClearsTheChallenge(): void
    {
        $start = $this->passkeyEnrolment->start(self::USER);
        $challenge = Base64Url::decode($this->pendingPasskeys()[0]->secret);
        $this->passkeyVerifier->registration = new PasskeyRegistration('raw-cred', 'PEM-KEY', 3, 'aaguid-1');
        $transports = ['internal', 7, str_repeat('x', 33), 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];

        $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(['name' => '  My key  ', 'transports' => $transports]), self::profile());

        $method = $this->methods->find(self::USER, $start['id']);
        static::assertNotNull($method);
        static::assertNotNull($method->confirmedAt);
        static::assertSame('', $method->secret);
        static::assertSame('My key', $method->name);
        static::assertSame('profile', $method->confirmedVia);
        $passkey = $this->email->passkeys->find($start['id']);
        static::assertNotNull($passkey);
        static::assertSame(['raw-cred', 'PEM-KEY', 'admin.test', 3, 'aaguid-1'], [$passkey->credentialId, $passkey->publicKey, $passkey->rpId, $passkey->signCount, $passkey->aaguid]);
        static::assertSame(['internal', 'a', 'b', 'c', 'd', 'e', 'f', 'g'], $passkey->transports);
        static::assertSame($challenge, $this->passkeyVerifier->registrationCalls[0]['challenge']);
        static::assertSame('{"type":"webauthn.create"}', $this->passkeyVerifier->registrationCalls[0]['clientDataJson']);
        static::assertSame([self::USER], array_column($this->notifications->calls, 0));
    }

    public function testConfirmIsSingleUse(): void
    {
        $this->passkeyVerifier->registration = new PasskeyRegistration('c1', 'PEM', 0, null);
        $start = $this->passkeyEnrolment->start(self::USER);
        $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile());

        $this->assertRefused(
            ManagementException::CODE_INVALID_INPUT,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile())
        );
    }

    public function testAlreadyRegisteredCredentialIsPasskeyInvalid(): void
    {
        $this->addPasskey('p1', 'admin.test');
        $this->passkeyVerifier->registration = new PasskeyRegistration('cred-p1', 'PEM', 0, null);
        $start = $this->passkeyEnrolment->start(self::USER);

        $this->assertRefused(
            ManagementException::CODE_PASSKEY_INVALID,
            fn () => $this->passkeyEnrolment->confirm(self::USER, $start['id'], $this->input(), self::profile())
        );
    }

    public function testFirstUsableMethodGetsRecoveryCodesAndTheSecondNone(): void
    {
        $first = $this->register();
        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $first['recoveryCodes']);

        $second = $this->register(['name' => 'Phone']);
        static::assertSame([], $second['recoveryCodes']);
        static::assertCount(2, $this->email->passkeys->rows);
    }

    public function testPasskeyOfAnotherHostDoesNotCountAsFirstUsableMethod(): void
    {
        $this->addPasskey('p1', 'staging.test');

        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $this->register()['recoveryCodes']);
    }

    public function testRename(): void
    {
        $this->addPasskey('p1', 'admin.test');

        $this->passkeyEnrolment->rename(self::USER, 'p1', '  Office key ');

        static::assertSame('Office key', $this->methods->find(self::USER, 'p1')?->name);
        $this->assertRefused(ManagementException::CODE_INVALID_INPUT, fn () => $this->passkeyEnrolment->rename(self::USER, 'p1', ''));
        $this->assertRefused(ManagementException::CODE_NOT_FOUND, fn () => $this->passkeyEnrolment->rename(self::USER, 'nope', 'X'));
        $this->addTotp('t1');
        $this->assertRefused(ManagementException::CODE_NOT_FOUND, fn () => $this->passkeyEnrolment->rename(self::USER, 't1', 'X'));
    }

    public function testStatusListsPasskeysWithHostAndSetupAllowed(): void
    {
        $this->addPasskey('p1', 'admin.test');
        $this->addPasskey('p2', 'staging.test');

        $status = $this->report->status(self::USER);

        $byId = array_column($status['methods'], null, 'id');
        static::assertSame('admin.test', $byId['p1']['rpId'] ?? null);
        static::assertTrue($byId['p1']['usable']);
        static::assertSame('staging.test', $byId['p2']['rpId'] ?? null);
        static::assertFalse($byId['p2']['usable']);
        static::assertTrue($status['configured']);
        static::assertTrue($status['passkeySetupAllowed']);
    }

    public function testPasskeySetupNotAllowedWithoutGateHttpsOrAtTheLimit(): void
    {
        $this->enabled = [MethodType::Totp];
        static::assertFalse($this->report->status(self::USER)['passkeySetupAllowed']);

        $this->enabled = [MethodType::Totp, MethodType::Passkey];
        $this->email->requests->pop();
        static::assertFalse($this->report->status(self::USER)['passkeySetupAllowed']);

        $this->email->httpsRequest('admin.test');
        for ($i = 0; $i < Defaults::PASSKEY_MAX_PER_USER; ++$i) {
            $this->addPasskey('p' . $i, 'admin.test');
        }
        static::assertFalse($this->report->status(self::USER)['passkeySetupAllowed']);
    }

    public function testUsersStatusListsUsablePasskeyTypeAndCardDataOnlyWithEnrolment(): void
    {
        $this->addPasskey('p1', 'admin.test');
        $this->addPasskey('p2', 'staging.test');

        $plain = $this->report->usersStatus([self::USER])[self::USER];
        static::assertSame(['passkey'], $plain['types']);
        static::assertArrayNotHasKey('passkeys', $plain);

        $full = $this->report->usersStatus([self::USER], true)[self::USER];
        static::assertSame(['Key p1', 'Key p2'], array_column($full['passkeys'] ?? [], 'name'));
        static::assertSame(['admin.test', 'staging.test'], array_column($full['passkeys'] ?? [], 'rpId'));
        static::assertSame(['name', 'rpId', 'createdAt', 'lastUsedAt'], array_keys(($full['passkeys'] ?? [])[0]));
    }

    private function addTotp(string $id): void
    {
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord($id, self::USER, 'totp', null, 'enc', $now, null, null, $now));
    }
}
