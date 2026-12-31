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
namespace MuckiAdmin2FA\tests\Integration\Controller;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;

final class UserAdminControllerTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
    }

    protected function tearDown(): void
    {
        $this->tearDownTokenEndpoint();
    }

    public function testResetRequiresPrivilege(): void
    {
        $target = $this->createUserWithToken(false);
        $this->setUpMethodFor($target['id']);
        $plain = $this->createUserWithToken(false);

        [$status] = $this->api('POST', '/users/' . $target['id'] . '/reset', $plain['token']);
        static::assertSame(403, $status);
        static::assertSame(1, $this->rowCount('mucki_admin_2fa_method', $target['id']));

        $withPrivilege = $this->createUserWithToken(false, ['mucki_admin_2fa.reset']);
        [$status] = $this->api('POST', '/users/' . $target['id'] . '/reset', $withPrivilege['token']);
        static::assertSame(204, $status);
        static::assertSame(0, $this->rowCount('mucki_admin_2fa_method', $target['id']));
    }

    public function testAdminResetsUserAndOpenChallengesButKeepsGraceStart(): void
    {
        $this->setConfig('required', 30, 7);
        $target = $this->createUserWithToken(false);
        $this->setUpMethodFor($target['id']);
        // The login of the target under policy "required" started its grace period.
        $grace = $this->states()->get($target['id'])->graceStartedAt;
        static::assertNotNull($grace);
        $this->getContainer()->get(Connection::class)->executeStatement(
            'INSERT INTO mucki_admin_2fa_challenge (id, token_hash, user_id, client_id, scopes, purpose, attempts, expires_at, created_at)
             VALUES (:id, :hash, :user, \'administration\', \'["write"]\', \'login\', 0, \'2099-01-01 00:00:00.000\', NOW(3))',
            ['id' => Uuid::randomBytes(), 'hash' => hash('sha256', 'x'), 'user' => Uuid::fromHexToBytes($target['id'])]
        );

        [$status] = $this->api('POST', '/users/' . $target['id'] . '/reset', $this->createUserWithToken(true)['token']);

        static::assertSame(204, $status);
        static::assertSame(0, $this->rowCount('mucki_admin_2fa_method', $target['id']));
        static::assertSame(0, $this->rowCount('mucki_admin_2fa_challenge', $target['id']));
        static::assertEquals($grace, $this->states()->get($target['id'])->graceStartedAt);
    }

    public function testCannotResetSelf(): void
    {
        $token = $this->adminToken();
        $this->addConfirmedTotp();

        [$status, $data] = $this->api('POST', '/users/' . $this->userId . '/reset', $token);

        static::assertSame(403, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__SELF_FORBIDDEN', self::errorCode($data));
        static::assertCount(1, $this->methodRepository()->listConfirmed($this->userId));
    }

    public function testNonAdminCannotResetAdmin(): void
    {
        $this->addConfirmedTotp();
        $operator = $this->createUserWithToken(false, ['mucki_admin_2fa.reset', 'mucki_admin_2fa.exempt']);

        [$status, $data] = $this->api('POST', '/users/' . $this->userId . '/reset', $operator['token']);
        static::assertSame(403, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__ADMIN_TARGET_FORBIDDEN', self::errorCode($data));
        static::assertCount(1, $this->methodRepository()->listConfirmed($this->userId));

        [$status] = $this->api('POST', '/users/' . $this->userId . '/exempt', $operator['token'], ['exempt' => true]);
        static::assertSame(403, $status);
        static::assertFalse($this->states()->get($this->userId)->exempt);
    }

    public function testUnknownOrMalformedTargetIs404(): void
    {
        foreach ([Uuid::randomHex(), 'nope'] as $id) {
            [$status] = $this->api('POST', '/users/' . $id . '/reset', $this->adminToken());
            static::assertSame(404, $status, $id);
        }
    }

    public function testExemptRequiresPrivilege(): void
    {
        $target = $this->createUserWithToken(false);
        $plain = $this->createUserWithToken(false, ['mucki_admin_2fa.reset']);

        [$status] = $this->api('POST', '/users/' . $target['id'] . '/exempt', $plain['token'], ['exempt' => true]);
        static::assertSame(403, $status);
        static::assertFalse($this->states()->get($target['id'])->exempt);

        $allowed = $this->createUserWithToken(false, ['mucki_admin_2fa.exempt']);
        [$status] = $this->api('POST', '/users/' . $target['id'] . '/exempt', $allowed['token'], ['exempt' => true]);
        static::assertSame(204, $status);
        $state = $this->states()->get($target['id']);
        static::assertTrue($state->exempt);
        static::assertSame($allowed['id'], $state->exemptBy);

        [$status] = $this->api('POST', '/users/' . $target['id'] . '/exempt', $allowed['token'], ['exempt' => false]);
        static::assertSame(204, $status);
        static::assertFalse($this->states()->get($target['id'])->exempt);
    }

    public function testExemptValidatesBodyAndSelf(): void
    {
        $target = $this->createUserWithToken(false);
        $token = $this->adminToken();

        foreach ([[], ['exempt' => 'true'], ['exempt' => 1], ['exempt' => null]] as $body) {
            [$status] = $this->api('POST', '/users/' . $target['id'] . '/exempt', $token, $body);
            static::assertSame(400, $status, (string) json_encode($body));
        }
        [$status] = $this->api('POST', '/users/' . $this->userId . '/exempt', $token, ['exempt' => true]);
        static::assertSame(403, $status);
    }

    public function testUsersStatusBulk(): void
    {
        $this->addConfirmedTotp();
        $other = $this->createUserWithToken(false);
        $this->states()->setExempt($other['id'], true, $this->userId, new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        $reader = $this->createUserWithToken(false, ['user:read']);
        $nobody = $this->createUserWithToken(false);

        [$status, $data] = $this->api('GET', '/users/status', $reader['token'], null, ['ids' => [$this->userId, $other['id']]]);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertSame(['configured' => true, 'exempt' => false, 'inGrace' => false], $data['users'][$this->userId]);
        static::assertSame(['configured' => false, 'exempt' => true, 'inGrace' => false], $data['users'][$other['id']]);

        [$status] = $this->api('GET', '/users/status', $nobody['token'], null, ['ids' => [$this->userId]]);
        static::assertSame(403, $status);

        [$status] = $this->api('GET', '/users/status', $reader['token'], null, ['ids' => ['bad id']]);
        static::assertSame(400, $status);
        [$status] = $this->api('GET', '/users/status', $reader['token'], null, ['ids' => 'scalar']);
        static::assertSame(400, $status);
        [$status, $data] = $this->api('GET', '/users/status', $reader['token']);
        static::assertSame(200, $status);
        static::assertSame([], $data['users']);
    }

    public function testUsersStatusNeverStartsGraceAndListsExemptUser(): void
    {
        $this->setConfig('required', 30, 7);
        $reader = $this->createUserWithToken(false, ['user:read']);
        $exempt = $this->createUserWithToken(false);
        $this->states()->setExempt($exempt['id'], true, $reader['id'], new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        // Created without any login, so that nothing has started a grace period yet.
        $target = $this->createUserWithoutLogin();
        static::assertNull($this->states()->get($target)->graceStartedAt);

        [$status, $data] = $this->api('GET', '/users/status', $reader['token'], null, ['ids' => [$target, $exempt['id']]]);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertSame(['configured' => false, 'exempt' => false, 'inGrace' => true], $data['users'][$target]);
        static::assertSame(['configured' => false, 'exempt' => true, 'inGrace' => false], $data['users'][$exempt['id']]);
        static::assertNull($this->states()->get($target)->graceStartedAt, 'reading the status must not start the grace period');
        static::assertSame(0, $this->rowCount('mucki_admin_2fa_user_state', $target));
    }

    private function createUserWithoutLogin(): string
    {
        $previousId = $this->userId;
        $previousName = $this->username;
        $id = $this->createAdminUser();
        $this->userId = $previousId;
        $this->username = $previousName;

        return $id;
    }

    private function adminToken(): string
    {
        return $this->accessToken();
    }

    private function states(): UserStateRepository
    {
        return new UserStateRepository($this->getContainer()->get(Connection::class), new Clock());
    }

    private function setUpMethodFor(string $userId): void
    {
        $previous = $this->userId;
        $this->userId = $userId;
        $this->addConfirmedTotp();
        $this->userId = $previous;
    }

    private function rowCount(string $table, string $userId): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM `' . $table . '` WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($userId)]
        );
    }
}
