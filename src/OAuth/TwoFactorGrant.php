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
namespace MuckiAdmin2FA\OAuth;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Factor\FactorResult;
use MuckiAdmin2FA\Factor\FactorVerifier;
use MuckiAdmin2FA\Factor\LoginLockout;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Second login step (grant_type=mucki_2fa): exchanges challenge + second factor for access and refresh token.
 * Request parameters: client_id, challenge, method (totp|email|recovery), code, remember_device (1|0).
 * Only login and setup challenges are accepted; a profile challenge (e-mail setup in the profile) never yields tokens.
 *
 * The core repositories only know the "password" grant for the administration client: client validation and
 * scope finalisation run with "password", so that the token carries the same scopes (write, user-verified)
 * as one from the core password grant.
 *
 * League 8/9 compatibility: overridden methods keep the league 8 parameter types (identical here);
 * return types are the ones league 9 declares. getRequestParameter etc. are only called.
 */
final class TwoFactorGrant extends AbstractGrant
{
    private const CORE_GRANT = 'password';
    private const TOKEN_PURPOSES = [Defaults::PURPOSE_LOGIN, Defaults::PURPOSE_SETUP];

    public function __construct(
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        private readonly ChallengeService $challenges,
        private readonly FactorVerifier $verifier,
        private readonly TwoFactorCompletion $completion,
        private readonly LoginLockout $lockout,
    ) {
        $this->setRefreshTokenRepository($refreshTokenRepository);
    }

    public function getIdentifier(): string
    {
        return Defaults::GRANT_TYPE;
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        \DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        $client = $this->validateClient($request);
        $challenge = $this->resolveChallenge($request, (string) $client->getIdentifier());
        $method = $this->requiredParameter('method', $request);
        // Before the factor is checked: a failure here must not burn a recovery code, TOTP step or setup.
        $scopes = $this->finalScopes($client, $challenge);
        $this->verifyFactor($challenge, $method, $this->requiredParameter('code', $request));

        try {
            $this->completion->complete($challenge, $method, $this->getRequestParameter('remember_device', $request) === '1');
        } catch (ChallengeException $e) {
            // Lost the race against a parallel request with the same challenge: no tokens.
            throw OAuthServerException::invalidGrant($e->reason);
        }

        $accessToken = $this->issueAccessToken($accessTokenTTL, $client, $challenge->userId, $scopes);
        $this->respondWithTokens($request, $responseType, $accessToken);
        $this->completion->succeeded($challenge, $method);

        return $responseType;
    }

    /**
     * The core ClientRepository accepts the administration client only for "password"/"refresh_token".
     */
    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        [$clientId, $clientSecret] = $this->getClientCredentials($request);

        if ($this->clientRepository->validateClient($clientId, $clientSecret, self::CORE_GRANT) === false) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        return $this->getClientEntityOrFail($clientId, $request);
    }

    /**
     * Rejects other purposes before any factor check, so no attempt is reserved and no code is used.
     */
    private function resolveChallenge(ServerRequestInterface $request, string $clientId): Challenge
    {
        try {
            $challenge = $this->challenges->resolve($this->requiredParameter('challenge', $request), $clientId);
        } catch (ChallengeException $e) {
            throw OAuthServerException::invalidGrant($e->reason);
        }
        if (!in_array($challenge->purpose, self::TOKEN_PURPOSES, true)) {
            throw OAuthServerException::invalidGrant();
        }

        return $challenge;
    }

    /**
     * FactorVerifier does all failure bookkeeping (attempt reservation, lockout, audit log).
     */
    private function verifyFactor(Challenge $challenge, string $method, string $code): void
    {
        match ($this->verifier->verify($challenge, $method, $code)) {
            FactorResult::Ok => null,
            FactorResult::Invalid => throw OAuthServerException::invalidGrant(),
            FactorResult::Locked => throw TwoFactorLockedException::create($this->lockout->retryAfterSeconds($challenge->userId)),
        };
    }

    /**
     * Scopes as requested in the password step; "password" keeps write (and user-verified, if requested).
     *
     * @return ScopeEntityInterface[]
     */
    private function finalScopes(ClientEntityInterface $client, Challenge $challenge): array
    {
        return $this->scopeRepository->finalizeScopes(
            $this->validateScopes($challenge->scopes),
            self::CORE_GRANT,
            $client,
            $challenge->userId
        );
    }

    private function respondWithTokens(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        AccessTokenEntityInterface $accessToken,
    ): void {
        $this->getEmitter()->emit(new RequestAccessTokenEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request, $accessToken));
        $responseType->setAccessToken($accessToken);

        $refreshToken = $this->issueRefreshToken($accessToken);
        if ($refreshToken !== null) {
            $this->getEmitter()->emit(new RequestRefreshTokenEvent(RequestEvent::REFRESH_TOKEN_ISSUED, $request, $refreshToken));
            $responseType->setRefreshToken($refreshToken);
        }
    }

    private function requiredParameter(string $name, ServerRequestInterface $request): string
    {
        $value = $this->getRequestParameter($name, $request);
        if (!is_string($value) || $value === '') {
            throw OAuthServerException::invalidRequest($name);
        }

        return $value;
    }
}
