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

use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\TwoFactorManager;
use MuckiAdmin2FA\Management\UserDirectory;
use Shopware\Core\Framework\Context;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Self-service of the logged-in user. Changes need a token confirmed with the password (scope user-verified).
 */
#[Route(defaults: ['_routeScope' => ['api']])]
final class SelfServiceController extends AbstractTwoFactorController
{
    private const PREFIX = '/api/_action/mucki-admin-2fa/me';
    private const NAME = 'api.action.mucki_admin_2fa.me.';

    public function __construct(
        private readonly TwoFactorManager $manager,
        private readonly UserDirectory $users,
    ) {
    }

    #[Route(path: self::PREFIX, name: self::NAME . 'status', defaults: ['auth_required' => true], methods: ['GET'])]
    public function status(Context $context): JsonResponse
    {
        return new JsonResponse($this->manager->status($this->actorId($context)));
    }

    #[Route(path: self::PREFIX . '/totp', name: self::NAME . 'totp.start', defaults: ['auth_required' => true], methods: ['POST'])]
    public function startTotp(Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);
        $userId = $this->actorId($context);
        $label = $this->users->find($userId)?->label() ?? 'admin';
        $name = $this->optionalNullableString($request, 'name');

        return $this->noStore($this->manager->startTotpSetup($userId, $label, $name));
    }

    #[Route(path: self::PREFIX . '/totp/{methodId}/confirm', name: self::NAME . 'totp.confirm', defaults: ['auth_required' => true], methods: ['POST'])]
    public function confirmTotp(string $methodId, Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);
        $userId = $this->actorId($context);
        $code = $this->requiredString($request, 'code');

        $codes = $this->manager->confirmTotpSetup(
            $userId,
            $this->validId($methodId),
            $code,
            EnrolmentContext::fromRequest($request, EnrolmentContext::VIA_PROFILE)
        );
        if ($codes === null) {
            throw ManagementException::invalidCode();
        }

        return $this->noStore(['recoveryCodes' => $codes]);
    }

    #[Route(path: self::PREFIX . '/methods/{methodId}', name: self::NAME . 'method.remove', defaults: ['auth_required' => true], methods: ['DELETE'])]
    public function removeMethod(string $methodId, Request $request, Context $context): Response
    {
        $this->requireUserVerified($request);
        $this->manager->removeMethod($this->actorId($context), $this->validId($methodId));

        return new Response(null, Response::HTTP_NO_CONTENT);
    }

    #[Route(path: self::PREFIX . '/recovery-codes', name: self::NAME . 'recovery_codes', defaults: ['auth_required' => true], methods: ['POST'])]
    public function regenerateRecoveryCodes(Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);

        return $this->noStore(['recoveryCodes' => $this->manager->regenerateRecoveryCodes($this->actorId($context))]);
    }

    #[Route(path: self::PREFIX . '/devices', name: self::NAME . 'devices', defaults: ['auth_required' => true], methods: ['GET'])]
    public function devices(Context $context): JsonResponse
    {
        return new JsonResponse(['devices' => $this->manager->listDevices($this->actorId($context))]);
    }

    #[Route(path: self::PREFIX . '/devices/{deviceId}', name: self::NAME . 'device.revoke', defaults: ['auth_required' => true], methods: ['DELETE'])]
    public function revokeDevice(string $deviceId, Context $context): Response
    {
        $this->manager->revokeDevice($this->actorId($context), $this->validId($deviceId));

        return new Response(null, Response::HTTP_NO_CONTENT);
    }
}
