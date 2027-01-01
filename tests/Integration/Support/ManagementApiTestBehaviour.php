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
namespace MuckiAdmin2FA\tests\Integration\Support;

use Doctrine\DBAL\Connection;
use OTPHP\TOTP;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Helpers for the plugin's Admin-API routes. Used together with TokenEndpointTestBehaviour and
 * AdminFunctionalTestBehaviour.
 *
 * A user-verified token is obtained the way the administration does it for the verify modal
 * (login.service verifyUserByUsername): a password grant with scope "user-verified", sent with the Bearer token
 * of the same user. There is no core test helper for it.
 */
trait ManagementApiTestBehaviour
{
    private const BASE = '/api/_action/mucki-admin-2fa';

    private function accessToken(bool $userVerified = false): string
    {
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        if (!$userVerified) {
            return $data['access_token'];
        }

        // Exactly the verify modal of the administration: scope "user-verified" plus the Bearer of the same user.
        [$status, $verified] = $this->passwordLogin(self::PASSWORD, ['scope' => 'user-verified'], $data['access_token']);
        static::assertSame(200, $status, (string) json_encode($verified));
        static::assertIsString($verified['access_token'] ?? null);

        return $verified['access_token'];
    }

    /**
     * @param array<string, mixed>|null $body
     * @param array<string, mixed> $query
     *
     * @return array{int, array<string, mixed>, \Symfony\Component\HttpFoundation\Response}
     */
    private function api(string $method, string $path, ?string $token, ?array $body = null, array $query = []): array
    {
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', $token === null ? '' : 'Bearer ' . $token);
        $uri = self::BASE . $path . ($query === [] ? '' : '?' . http_build_query($query));
        $browser->request(
            $method,
            $uri,
            [],
            [],
            ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'],
            $body === null ? null : (string) json_encode($body)
        );
        $response = $browser->getResponse();
        $content = (string) $response->getContent();
        $data = $content === '' ? [] : json_decode($content, true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($data);

        return [$response->getStatusCode(), $data, $response];
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function errorCode(array $data): ?string
    {
        $errors = $data['errors'] ?? null;

        return is_array($errors) && is_array($errors[0] ?? null) ? ($errors[0]['code'] ?? null) : null;
    }

    private function totpNow(string $secret): string
    {
        return TOTP::createFromSecret($secret)->now();
    }

    /**
     * @param list<string> $privileges
     *
     * @return array{id: string, username: string, token: string}
     */
    private function createUserWithToken(bool $admin, array $privileges = [], bool $userVerified = false): array
    {
        $id = Uuid::randomHex();
        $username = 'mucki2fa_op_' . $id;
        $connection = $this->getContainer()->get(Connection::class);
        $localeId = Uuid::fromBytesToHex((string) $connection->fetchOne('SELECT id FROM locale LIMIT 1'));
        $user = [
            'id' => $id,
            'username' => $username,
            'password' => self::PASSWORD,
            'firstName' => 'Op',
            'lastName' => 'User',
            'email' => $id . '@example.test',
            'localeId' => $localeId,
            'admin' => $admin,
        ];
        if ($privileges !== []) {
            $user['aclRoles'] = [['id' => Uuid::randomHex(), 'name' => 'mucki2fa test ' . $id, 'privileges' => $privileges]];
        }
        $this->getContainer()->get('user.repository')->create([$user], Context::createDefaultContext());

        [$status, $data] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'password',
            'scopes' => 'write',
            'username' => $username,
            'password' => self::PASSWORD,
        ]);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        $token = $data['access_token'];
        if ($userVerified) {
            [$status, $verified] = $this->tokenRequest([
                'client_id' => 'administration',
                'grant_type' => 'password',
                'scope' => 'user-verified',
                'username' => $username,
                'password' => self::PASSWORD,
            ], $token);
            static::assertSame(200, $status, (string) json_encode($verified));
            static::assertIsString($verified['access_token'] ?? null);
            $token = $verified['access_token'];
        }

        return ['id' => $id, 'username' => $username, 'token' => $token];
    }
}
