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
use MuckiAdmin2FA\Management\EmailEnrolment;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\PasskeyEnrolment;
use MuckiAdmin2FA\Management\StatusReport;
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
        private readonly EmailEnrolment $emailEnrolment,
        private readonly StatusReport $report,
        private readonly PasskeyEnrolment $passkeyEnrolment,
    ) {
    }

    #[Route(path: self::PREFIX, name: self::NAME . 'status', defaults: ['auth_required' => true], methods: ['GET'])]
    public function status(Context $context): JsonResponse
    {
        return new JsonResponse($this->report->status($this->actorId($context)));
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

    /**
     * Starts the e-mail setup: creates the pending method and sends the code to the user's current address.
     */
    #[Route(
        path: self::PREFIX . '/email',
        name: self::NAME . 'email.start',
        defaults: ['auth_required' => true],
        methods: ['POST']
    )]
    public function startEmail(Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);

        return $this->noStore($this->emailEnrolment->startEmailSetup($this->actorId($context)));
    }

    #[Route(
        path: self::PREFIX . '/email/{methodId}/resend',
        name: self::NAME . 'email.resend',
        defaults: ['auth_required' => true],
        methods: ['POST']
    )]
    public function resendEmail(string $methodId, Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);
        $userId = $this->actorId($context);

        return $this->noStore($this->emailEnrolment->resendEmailSetup($userId, $this->validId($methodId)));
    }

    #[Route(
        path: self::PREFIX . '/email/{methodId}/confirm',
        name: self::NAME . 'email.confirm',
        defaults: ['auth_required' => true],
        methods: ['POST']
    )]
    public function confirmEmail(string $methodId, Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);
        $userId = $this->actorId($context);
        $code = $this->requiredString($request, 'code');

        $codes = $this->emailEnrolment->confirmEmailSetup(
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

    /**
     * Starts a passkey registration (HTTPS only): publicKey options for navigator.credentials.create().
     */
    #[Route(
        path: self::PREFIX . '/passkey',
        name: self::NAME . 'passkey.start',
        defaults: ['auth_required' => true],
        methods: ['POST']
    )]
    public function startPasskey(Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);

        return $this->noStore($this->passkeyEnrolment->start($this->actorId($context)));
    }

    /**
     * Body: name, client_data_json and attestation_object (base64url), transports (optional list of strings).
     */
    #[Route(
        path: self::PREFIX . '/passkey/{methodId}/confirm',
        name: self::NAME . 'passkey.confirm',
        defaults: ['auth_required' => true],
        methods: ['POST']
    )]
    public function confirmPasskey(string $methodId, Request $request, Context $context): JsonResponse
    {
        $this->requireUserVerified($request);
        $body = $request->request->all();
        $input = array_intersect_key($body, array_flip(['name', 'client_data_json', 'attestation_object', 'transports']));

        return $this->noStore($this->passkeyEnrolment->confirm(
            $this->actorId($context),
            $this->validId($methodId),
            $input,
            EnrolmentContext::fromRequest($request, EnrolmentContext::VIA_PROFILE)
        ));
    }

    #[Route(
        path: self::PREFIX . '/passkey/{methodId}',
        name: self::NAME . 'passkey.rename',
        defaults: ['auth_required' => true],
        methods: ['PATCH']
    )]
    public function renamePasskey(string $methodId, Request $request, Context $context): Response
    {
        $this->requireUserVerified($request);
        $name = (string) $this->optionalNullableString($request, 'name');
        $this->passkeyEnrolment->rename($this->actorId($context), $this->validId($methodId), $name);

        return new Response(null, Response::HTTP_NO_CONTENT);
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
