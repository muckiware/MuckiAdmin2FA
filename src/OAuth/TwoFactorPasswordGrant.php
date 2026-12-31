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

use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use MuckiAdmin2FA\Core\Defaults;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Replaces the core "password" grant. After the password is verified the LoginGate decides whether
 * tokens are issued (exactly like the core grant) or a 401 with a challenge is returned instead.
 *
 * League 8/9 compatibility: only respondToAccessTokenRequest is overridden; its parameter types are
 * identical in both versions and the return type is the one v9 declares (v8 declares none).
 */
final class TwoFactorPasswordGrant extends PasswordGrant
{
    public function __construct(
        UserRepositoryInterface $userRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        private readonly LoginGate $gate,
        private readonly ExternalTokenRemover $externalTokenRemover,
        private readonly BearerUserResolver $bearerUserResolver,
        private readonly OAuthRateLimitResetter $rateLimitResetter,
    ) {
        parent::__construct($userRepository, $refreshTokenRepository);
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        \DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        $client = $this->validateClient($request);
        $user = $this->validateUser($request, $client);
        $userId = (string) $user->getIdentifier();
        $scopes = $this->requestedScopes($request);

        $decision = $this->gate->decide($userId, (string) $client->getIdentifier(), $scopes, [
            'device' => $this->deviceHint($request),
            'bearerUserId' => $this->bearerUserHint($scopes),
        ]);
        if (!$decision->issueToken) {
            // The password was correct: undo the core's OAuth limiter hit, the core resets only on success.
            $this->rateLimitResetter->reset();

            throw TwoFactorRequiredException::fromDecision($decision);
        }

        // Same as the 6.7 core grant (ShopwarePasswordGrantType); a no-op on 6.6.
        $this->externalTokenRemover->remove($userId);

        return parent::respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);
    }

    /**
     * @return list<string>
     */
    private function requestedScopes(ServerRequestInterface $request): array
    {
        $scopes = $this->validateScopes($this->getRequestParameter('scope', $request, $this->defaultScope));

        return array_values(array_map(
            static fn (ScopeEntityInterface $s): string => (string) $s->getIdentifier(),
            $scopes
        ));
    }

    /**
     * The bearer is only looked at for a password re-confirmation (scope user-verified).
     *
     * @param list<string> $scopes
     */
    private function bearerUserHint(array $scopes): ?string
    {
        return in_array(LoginGate::SCOPE_USER_VERIFIED, $scopes, true) ? $this->bearerUserResolver->resolve() : null;
    }

    private function deviceHint(ServerRequestInterface $request): ?string
    {
        $device = $this->getRequestParameter(Defaults::DEVICE_PARAMETER, $request);

        return is_string($device) && $device !== '' ? $device : null;
    }
}
