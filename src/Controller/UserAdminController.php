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

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\TwoFactorManager;
use Shopware\Core\Framework\Context;
use Shopware\Core\PlatformRequest;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Administration of other users' second factor: status list, reset, service account flag.
 */
#[Route(defaults: ['_routeScope' => ['api']])]
final class UserAdminController extends AbstractTwoFactorController
{
    private const PREFIX = '/api/_action/mucki-admin-2fa/users';
    private const NAME = 'api.action.mucki_admin_2fa.users.';
    private const MAX_IDS = 100;

    public function __construct(private readonly TwoFactorManager $manager)
    {
    }

    #[Route(
        path: self::PREFIX . '/status',
        name: self::NAME . 'status',
        defaults: ['auth_required' => true, PlatformRequest::ATTRIBUTE_ACL => ['user:read']],
        methods: ['GET']
    )]
    public function status(Request $request): JsonResponse
    {
        $ids = $request->query->all()['ids'] ?? [];
        if (!is_array($ids) || count($ids) > self::MAX_IDS) {
            throw ManagementException::invalidInput('"ids" must be a list of at most ' . self::MAX_IDS . ' user ids.');
        }
        $valid = [];
        foreach ($ids as $id) {
            if (!is_string($id) || preg_match('/^[0-9a-fA-F]{32}$/', $id) !== 1) {
                throw ManagementException::invalidInput('"ids" must contain 32 character hex ids.');
            }
            $valid[strtolower($id)] = true;
        }

        return new JsonResponse(['users' => (object) $this->manager->usersStatus(array_map('strval', array_keys($valid)))]);
    }

    #[Route(
        path: self::PREFIX . '/{userId}/reset',
        name: self::NAME . 'reset',
        defaults: ['auth_required' => true, PlatformRequest::ATTRIBUTE_ACL => [Defaults::PRIVILEGE_RESET]],
        methods: ['POST']
    )]
    public function reset(string $userId, Context $context): Response
    {
        $actor = $this->actorId($context);
        $target = $this->validId($userId);
        $this->manager->authorizeAdministration($target, $actor);
        $this->manager->reset($target, $actor);

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(
        path: self::PREFIX . '/{userId}/exempt',
        name: self::NAME . 'exempt',
        defaults: ['auth_required' => true, PlatformRequest::ATTRIBUTE_ACL => [Defaults::PRIVILEGE_EXEMPT]],
        methods: ['POST']
    )]
    public function exempt(string $userId, Request $request, Context $context): Response
    {
        $actor = $this->actorId($context);
        $target = $this->validId($userId);
        $exempt = $request->request->all()['exempt'] ?? null;
        if (!is_bool($exempt)) {
            throw ManagementException::invalidInput('The parameter "exempt" must be a boolean.');
        }
        $this->manager->authorizeAdministration($target, $actor);
        $this->manager->setExempt($target, $exempt, $actor);

        return new Response(null, Response::HTTP_NO_CONTENT);
    }
}
