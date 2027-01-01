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

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\SendOutcome;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\TwoFactorManager;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Routes of the login step before any token exists: the challenge is the only permission. TOTP setup during the
 * forced login, and sending the e-mail code (login with an e-mail method, or e-mail setup during the forced login).
 * None of them reserves a verification attempt; the attempts are spent on the code check of the mucki_2fa grant.
 */
#[Route(defaults: ['_routeScope' => ['api']])]
final class ChallengeSetupController extends AbstractTwoFactorController
{
    private const DEFAULT_CLIENT = 'administration';

    public function __construct(
        private readonly ChallengeService $challenges,
        private readonly TwoFactorManager $manager,
        private readonly UsableMethods $usableMethods,
        private readonly EmailCodeService $emailCodes,
        private readonly AuditLogger $audit,
    ) {
    }

    /**
     * Does not reserve a challenge attempt; the attempts are spent on the code check of the mucki_2fa grant.
     */
    #[Route(path: '/api/_action/mucki-admin-2fa/challenge/totp', name: 'api.action.mucki_admin_2fa.challenge.totp', defaults: ['auth_required' => false], methods: ['POST'])]
    public function setup(Request $request): JsonResponse
    {
        $challenge = $this->resolveChallenge($request);
        if ($challenge->purpose !== Defaults::PURPOSE_SETUP) {
            throw ManagementException::invalidInput('The challenge is not a setup challenge.');
        }

        return $this->noStore($this->manager->startChallengeSetup($challenge));
    }

    /**
     * Sends a new e-mail code for the challenge. Login: only with a usable e-mail method (no difference between none
     * and an unusable one). Setup: only if the operator rule offers e-mail; creates or reuses the pending method.
     * Send limits are enforced by EmailCodeService (429), failures are never detailed (503).
     */
    #[Route(
        path: '/api/_action/mucki-admin-2fa/challenge/email',
        name: 'api.action.mucki_admin_2fa.challenge.email',
        defaults: ['auth_required' => false],
        methods: ['POST']
    )]
    public function email(Request $request): JsonResponse
    {
        $challenge = $this->resolveChallenge($request);
        if ($challenge->purpose === Defaults::PURPOSE_LOGIN) {
            $this->requireUsableEmailMethod($challenge->userId);
        } elseif ($challenge->purpose === Defaults::PURPOSE_SETUP) {
            $this->manager->startChallengeEmailSetup($challenge);
        } else {
            throw ManagementException::invalidInput('E-mail is not available for this challenge.');
        }

        return $this->sendCode($challenge);
    }

    /**
     * @throws ManagementException invalid input, or the challenge is unknown, foreign, consumed or expired
     */
    private function resolveChallenge(Request $request): Challenge
    {
        $token = $this->requiredString($request, 'challenge');
        $clientId = $this->optionalString($request, 'client_id', self::DEFAULT_CLIENT);

        try {
            return $this->challenges->resolve($token, $clientId);
        } catch (ChallengeException $e) {
            throw ManagementException::challengeUnusable($e->reason);
        }
    }

    private function requireUsableEmailMethod(string $userId): void
    {
        foreach ($this->usableMethods->list($userId) as $method) {
            if ($method->type === MethodType::Email->value) {
                return;
            }
        }

        throw ManagementException::invalidInput('E-mail is not available for this challenge.');
    }

    private function sendCode(Challenge $challenge): JsonResponse
    {
        try {
            $outcome = $this->emailCodes->send($challenge);
        } catch (\Throwable $e) {
            // Storage error after the permit was released: user id and exception class only, never the address.
            $this->audit->log(AuditEvent::EmailCodeFailed, ['user' => $challenge->userId, 'reason' => $e::class]);

            throw ManagementException::emailFailed();
        }

        return match ($outcome->status) {
            SendOutcome::SENT => $this->noStore(
                ['resend_in' => $outcome->resendIn, 'email_hint' => $outcome->emailHint]
            ),
            SendOutcome::THROTTLED => throw ManagementException::emailThrottled($outcome->resendIn),
            default => throw ManagementException::emailFailed(),
        };
    }
}
