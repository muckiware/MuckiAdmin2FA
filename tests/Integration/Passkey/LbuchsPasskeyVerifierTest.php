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
namespace MuckiAdmin2FA\tests\Integration\Passkey;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\LbuchsPasskeyVerifier;
use MuckiAdmin2FA\Passkey\PasskeyAssertion;
use MuckiAdmin2FA\Passkey\PasskeyAuthenticator;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\PasskeyRegistration;
use MuckiAdmin2FA\Passkey\PasskeyVerifier;
use MuckiAdmin2FA\Passkey\RelyingParty;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodRepository;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyRepository;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use MuckiAdmin2FA\tests\Support\SoftwareAuthenticator;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\XmlFileLoader;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Real WebAuthn ceremonies against lbuchs/webauthn with a software authenticator.
 */
final class LbuchsPasskeyVerifierTest extends TestCase
{
    use IntegrationTestBehaviour;

    private const USER_HANDLE = "\x01\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89\xab\xcd\xef";

    private LbuchsPasskeyVerifier $verifier;
    private RelyingParty $rp;
    private SoftwareAuthenticator $device;

    protected function setUp(): void
    {
        $this->verifier = new LbuchsPasskeyVerifier($this->getContainer()->get(Settings::class));
        $this->rp = new RelyingParty('admin.test', 'https://admin.test');
        $this->device = new SoftwareAuthenticator('admin.test', 'https://admin.test');
    }

    public function testRegistrationAndAssertionRoundTrip(): void
    {
        $connection = $this->getContainer()->get(Connection::class);
        $userId = $this->createAdminUser($connection);
        $userHandle = Uuid::fromHexToBytes($userId);
        [$registration, $credentialId] = $this->registerCredential($userHandle);
        static::assertSame($credentialId, $registration->credentialId);
        static::assertStringStartsWith('-----BEGIN PUBLIC KEY-----', $registration->publicKey);
        static::assertSame(0, $registration->signCount);
        static::assertNull($registration->aaguid, 'all-zero AAGUID of attestation none');

        $methodId = $this->storeCredential($connection, $userId, $registration);
        $passkeys = new PasskeyRepository($connection);
        $methods = new MethodRepository($connection, new Clock());
        $stored = $passkeys->findByCredential($credentialId, 'admin.test');
        static::assertNotNull($stored, 'binary credential id survives the round trip');
        static::assertSame($methodId, $stored->methodId);

        $authenticator = new PasskeyAuthenticator($passkeys, $methods, $this->verifier, new AuditLogger(new RecordingLogger()), new Clock());
        $challenge = random_bytes(32);
        $assertion = $this->device->assert($challenge, $credentialId);
        $record = $authenticator->authenticate($this->viaParameters($assertion), $challenge, $this->rp, $userId);

        static::assertSame(1, $record->signCount);
        static::assertSame(1, $passkeys->find($methodId)?->signCount);
        static::assertNotNull($methods->find($userId, $methodId)?->lastUsedAt);

        $second = random_bytes(32);
        static::assertSame(2, $authenticator->authenticate($this->device->assert($second, $credentialId), $second, $this->rp, null)->signCount);
    }

    public function testAssertionWithoutUserVerificationRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $challenge = random_bytes(32);
        $assertion = $this->device->assert($challenge, $credentialId, ['up' => true, 'uv' => false]);

        $this->assertReason('user_verification', fn () => $this->verifier->verifyAssertion($this->rp, $assertion, $registration->publicKey, $challenge));
    }

    public function testRegistrationWithoutUserVerificationRejected(): void
    {
        $challenge = random_bytes(32);
        $created = $this->device->register($challenge, self::USER_HANDLE, ['up' => true, 'uv' => false]);

        $this->assertReason('user_verification', fn () => $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], $created['attestationObject'], $challenge));
    }

    public function testAssertionWithoutUserPresenceRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $challenge = random_bytes(32);
        $assertion = $this->device->assert($challenge, $credentialId, ['up' => false, 'uv' => true]);

        $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $assertion, $registration->publicKey, $challenge));
    }

    public function testWrongOriginRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        foreach (['https://evil.test', 'https://x.admin.test', 'https://admin.test:8443', 'http://admin.test'] as $origin) {
            $challenge = random_bytes(32);
            $assertion = $this->device->assert($challenge, $credentialId, origin: $origin);
            $this->assertReason('origin', fn () => $this->verifier->verifyAssertion($this->rp, $assertion, $registration->publicKey, $challenge));
        }

        $subdomainDevice = new SoftwareAuthenticator('admin.test', 'https://x.admin.test');
        $challenge = random_bytes(32);
        $created = $subdomainDevice->register($challenge, self::USER_HANDLE);
        $this->assertReason('origin', fn () => $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], $created['attestationObject'], $challenge));
    }

    public function testWrongChallengeRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $assertion = $this->device->assert(random_bytes(32), $credentialId);
        $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $assertion, $registration->publicKey, random_bytes(32)));

        $created = $this->device->register(random_bytes(32), self::USER_HANDLE);
        $this->assertReason('signature', fn () => $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], $created['attestationObject'], random_bytes(32)));
    }

    public function testWrongRpIdRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $challenge = random_bytes(32);
        $assertion = $this->device->withRpId('evil.test')->assert($challenge, $credentialId);
        $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $assertion, $registration->publicKey, $challenge));

        $created = $this->device->withRpId('evil.test')->register($challenge, self::USER_HANDLE);
        $this->assertReason('signature', fn () => $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], $created['attestationObject'], $challenge));
    }

    public function testTamperedSignatureAndTypeRejected(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $challenge = random_bytes(32);
        $a = $this->device->assert($challenge, $credentialId);
        $tampered = new PasskeyAssertion($a->credentialId, $a->clientDataJson, $a->authenticatorData, strrev($a->signature), $a->userHandle);
        $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $tampered, $registration->publicKey, $challenge));

        $created = $this->device->register($challenge, self::USER_HANDLE);
        $asGet = new PasskeyAssertion($a->credentialId, $created['clientDataJson'], $a->authenticatorData, $a->signature, null);
        $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $asGet, $registration->publicKey, $challenge));

        $garbage = new PasskeyAssertion($a->credentialId, 'not json', $a->authenticatorData, $a->signature, null);
        $this->assertReason('malformed', fn () => $this->verifier->verifyAssertion($this->rp, $garbage, $registration->publicKey, $challenge));
    }

    public function testHostileAuthenticatorDataFailsClosed(): void
    {
        [$registration, $credentialId] = $this->registerCredential();
        $challenge = random_bytes(32);
        $a = $this->device->assert($challenge, $credentialId);
        $rpHash = hash('sha256', 'admin.test', true);
        $cases = [
            'too short' => $rpHash,
            'attested data flag with empty COSE map' => $rpHash . chr(0x45) . pack('N', 1) . str_repeat("\x00", 16) . pack('n', 1) . 'c' . "\xa0",
            'attested data flag with truncated CBOR' => $rpHash . chr(0x45) . pack('N', 1) . str_repeat("\x00", 16) . pack('n', 1) . 'c' . "\xa5\x01",
            'extension flag with garbage' => $rpHash . chr(0x85) . pack('N', 1) . "\xff\xff",
        ];
        // PHPUnit lowers error_reporting() during a test; production reports warnings, so exercise the guard with E_ALL.
        $previous = error_reporting(E_ALL);
        try {
            foreach ($cases as $authData) {
                $hostile = new PasskeyAssertion($a->credentialId, $a->clientDataJson, $authData, $a->signature, null);
                $this->assertReason('signature', fn () => $this->verifier->verifyAssertion($this->rp, $hostile, $registration->publicKey, $challenge));
            }
            $created = $this->device->register($challenge, self::USER_HANDLE);
            $this->assertReason('signature', fn () => $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], "\xa1\x63fmt\x01", $challenge));
        } finally {
            error_reporting($previous);
        }
    }

    public function testOptionsShape(): void
    {
        $challenge = random_bytes(32);
        $exclude = [random_bytes(32), "\x00\xff"];
        $create = $this->verifier->creationOptions($this->rp, self::USER_HANDLE, 'anna', 'Anna Admin', $exclude, $challenge);

        static::assertSame('admin.test', $create['rp']['id']);
        static::assertNotSame('', $create['rp']['name']);
        static::assertSame(['id' => Base64Url::encode(self::USER_HANDLE), 'name' => 'anna', 'displayName' => 'Anna Admin'], $create['user']);
        static::assertSame(Base64Url::encode($challenge), $create['challenge']);
        static::assertSame('required', $create['authenticatorSelection']['residentKey']);
        static::assertTrue($create['authenticatorSelection']['requireResidentKey']);
        static::assertSame('required', $create['authenticatorSelection']['userVerification']);
        static::assertSame('none', $create['attestation']);
        static::assertSame(120000, $create['timeout']);
        static::assertContains(['type' => 'public-key', 'alg' => -7], $create['pubKeyCredParams']);
        static::assertSame(
            [['type' => 'public-key', 'id' => Base64Url::encode($exclude[0])], ['type' => 'public-key', 'id' => Base64Url::encode($exclude[1])]],
            $create['excludeCredentials']
        );

        $get = $this->verifier->requestOptions($this->rp, [$exclude[1]], $challenge);
        static::assertSame(Base64Url::encode($challenge), $get['challenge']);
        static::assertSame('admin.test', $get['rpId']);
        static::assertSame('required', $get['userVerification']);
        static::assertSame(120000, $get['timeout']);
        static::assertSame([['type' => 'public-key', 'id' => Base64Url::encode($exclude[1])]], $get['allowCredentials']);

        static::assertSame([], $this->verifier->requestOptions($this->rp, [], $challenge)['allowCredentials']);
        json_encode($create, JSON_THROW_ON_ERROR);
    }

    public function testServiceWiring(): void
    {
        // The services are private and not consumed yet (grant/controllers follow), so read the definitions.
        $builder = new ContainerBuilder();
        (new XmlFileLoader($builder, new FileLocator(__DIR__ . '/../../../src/Resources/config')))->load('services.xml');

        static::assertSame(LbuchsPasskeyVerifier::class, (string) $builder->getAlias(PasskeyVerifier::class));
        static::assertEquals(new Reference('request_stack'), $builder->getDefinition(RelyingPartyResolver::class)->getArgument(0));
        static::assertEquals(new Reference(PasskeyVerifier::class), $builder->getDefinition(PasskeyAuthenticator::class)->getArgument(2));
    }

    /**
     * @return array{0: PasskeyRegistration, 1: string}
     */
    private function registerCredential(string $userHandle = self::USER_HANDLE): array
    {
        $challenge = random_bytes(32);
        $created = $this->device->register($challenge, $userHandle);
        $registration = $this->verifier->verifyRegistration($this->rp, $created['clientDataJson'], $created['attestationObject'], $challenge);

        return [$registration, $created['credentialId']];
    }

    /**
     * The browser sends base64url values; decode them the way the grant will.
     */
    private function viaParameters(PasskeyAssertion $a): PasskeyAssertion
    {
        return PasskeyAssertion::fromParameters([
            'credential_id' => Base64Url::encode($a->credentialId),
            'client_data_json' => Base64Url::encode($a->clientDataJson),
            'authenticator_data' => Base64Url::encode($a->authenticatorData),
            'signature' => Base64Url::encode($a->signature),
            'user_handle' => Base64Url::encode((string) $a->userHandle),
        ]);
    }

    private function storeCredential(Connection $connection, string $userId, PasskeyRegistration $registration): string
    {
        $methodId = Uuid::randomHex();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        (new MethodRepository($connection, new Clock()))->insert(new MethodRecord($methodId, $userId, 'passkey', 'Key', '', $now, null, null, $now));
        (new PasskeyRepository($connection))->insert(new PasskeyRecord(
            $methodId,
            $userId,
            $registration->credentialId,
            $registration->publicKey,
            'admin.test',
            $registration->signCount,
            $registration->aaguid,
            [],
            $now,
        ));

        return $methodId;
    }

    private function assertReason(string $reason, callable $call): void
    {
        try {
            $call();
            static::fail('expected PasskeyException ' . $reason);
        } catch (PasskeyException $e) {
            static::assertSame($reason, $e->reason);
        }
    }

    private function createAdminUser(Connection $connection): string
    {
        $id = Uuid::randomHex();
        $localeId = Uuid::fromBytesToHex((string) $connection->fetchOne('SELECT id FROM locale LIMIT 1'));
        /** @var EntityRepository $users */
        $users = $this->getContainer()->get('user.repository');
        $users->create([[
            'id' => $id,
            'username' => 'mucki2fa_' . $id,
            'password' => 'Test-Password-123!',
            'firstName' => 'Test',
            'lastName' => 'User',
            'email' => $id . '@example.test',
            'localeId' => $localeId,
            'admin' => true,
        ]], Context::createDefaultContext());

        return $id;
    }
}
