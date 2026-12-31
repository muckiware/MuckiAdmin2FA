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
namespace MuckiAdmin2FA\Controller;

use MuckiAdmin2FA\Management\ManagementException;
use Shopware\Core\Framework\Api\Context\AdminApiSource;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

/**
 * Shared boundary checks of the plugin routes. The controllers only validate input and delegate.
 */
abstract class AbstractTwoFactorController extends AbstractController
{
    private const SCOPE_USER_VERIFIED = 'user-verified';
    private const ID_PATTERN = '/^[0-9a-f]{32}$/';

    /**
     * @throws ManagementException the token does not belong to a user
     */
    protected function actorId(Context $context): string
    {
        $source = $context->getSource();
        $userId = $source instanceof AdminApiSource ? $source->getUserId() : null;
        if ($userId === null || $userId === '') {
            throw ManagementException::userRequired();
        }

        return $userId;
    }

    /**
     * @throws ManagementException the token was not confirmed with the password
     */
    protected function requireUserVerified(Request $request): void
    {
        $scopes = $request->attributes->get(PlatformRequest::ATTRIBUTE_OAUTH_SCOPES);
        if (!is_array($scopes) || !in_array(self::SCOPE_USER_VERIFIED, $scopes, true)) {
            throw ManagementException::userVerificationRequired();
        }
    }

    /**
     * @throws ManagementException not a 32 character hex id (an id that cannot exist is a 404)
     */
    protected function validId(string $id): string
    {
        $id = strtolower($id);
        if (preg_match(self::ID_PATTERN, $id) !== 1) {
            throw ManagementException::notFound();
        }

        return $id;
    }

    /**
     * @param array<string, mixed>|list<mixed> $data
     */
    protected function noStore(array $data): JsonResponse
    {
        $response = new JsonResponse($data);
        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Pragma', 'no-cache');

        return $response;
    }

    /**
     * @throws ManagementException missing, empty or not a string
     */
    protected function requiredString(Request $request, string $name): string
    {
        $value = $request->request->all()[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw ManagementException::invalidInput(sprintf('The parameter "%s" is required and must be a string.', $name));
        }

        return $value;
    }

    /**
     * @throws ManagementException present but not a (non-empty) string
     */
    protected function optionalString(Request $request, string $name, string $default): string
    {
        if (($request->request->all()[$name] ?? null) === null) {
            return $default;
        }

        return $this->requiredString($request, $name);
    }

    /**
     * Absent or null gives null; any string (also empty) is passed on.
     *
     * @throws ManagementException present but not a string
     */
    protected function optionalNullableString(Request $request, string $name): ?string
    {
        $value = $request->request->all()[$name] ?? null;
        if ($value === null) {
            return null;
        }
        if (!is_string($value)) {
            throw ManagementException::invalidInput(sprintf('The parameter "%s" must be a string.', $name));
        }

        return $value;
    }
}
