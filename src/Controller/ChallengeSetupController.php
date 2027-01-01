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

use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\TwoFactorManager;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/**
 * TOTP setup during the forced login: no token exists yet, the setup challenge is the only permission.
 */
#[Route(defaults: ['_routeScope' => ['api']])]
final class ChallengeSetupController extends AbstractTwoFactorController
{
    private const DEFAULT_CLIENT = 'administration';

    public function __construct(
        private readonly ChallengeService $challenges,
        private readonly TwoFactorManager $manager,
    ) {
    }

    /**
     * Does not reserve a challenge attempt; the attempts are spent on the code check of the mucki_2fa grant.
     */
    #[Route(path: '/api/_action/mucki-admin-2fa/challenge/totp', name: 'api.action.mucki_admin_2fa.challenge.totp', defaults: ['auth_required' => false], methods: ['POST'])]
    public function setup(Request $request): JsonResponse
    {
        $token = $this->requiredString($request, 'challenge');
        $clientId = $this->optionalString($request, 'client_id', self::DEFAULT_CLIENT);

        try {
            $challenge = $this->challenges->resolve($token, $clientId);
        } catch (ChallengeException $e) {
            throw ManagementException::challengeUnusable($e->reason);
        }
        if ($challenge->purpose !== Defaults::PURPOSE_SETUP) {
            throw ManagementException::invalidInput('The challenge is not a setup challenge.');
        }

        return $this->noStore($this->manager->startChallengeSetup($challenge));
    }
}
