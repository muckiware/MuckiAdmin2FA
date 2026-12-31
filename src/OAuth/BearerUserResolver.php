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

use Shopware\Core\Framework\Api\OAuth\SymfonyBearerTokenValidator;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Resolves the user of a valid bearer token sent along with the token request (Authorization header).
 * Never throws: any problem means "no bearer user".
 */
final readonly class BearerUserResolver
{
    public function __construct(
        private RequestStack $requestStack,
        private SymfonyBearerTokenValidator $validator,
    ) {
    }

    public function resolve(): ?string
    {
        try {
            $request = $this->requestStack->getMainRequest();
            if ($request === null || !$request->headers->has('authorization')) {
                return null;
            }

            // Validate a clone so that the OAuth attributes never leak into the real token request.
            // One argument only: 6.6 has no second parameter, 6.7 defaults it to false (no resource-bound tokens).
            $clone = clone $request;
            $this->validator->validateAuthorization($clone);
            $userId = $clone->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_USER_ID);

            return is_string($userId) && $userId !== '' ? $userId : null;
        } catch (\Throwable) {
            return null;
        }
    }
}
