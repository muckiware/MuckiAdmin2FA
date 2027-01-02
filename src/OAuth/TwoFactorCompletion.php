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

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Email\SupersededEmailMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentNotification;
use MuckiAdmin2FA\Factor\LoginLockout;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Everything the mucki_2fa grant does after the second factor was verified, free of League dependencies.
 * complete() runs before the tokens are issued, succeeded() after.
 */
final readonly class TwoFactorCompletion
{
    public function __construct(
        private ChallengeService $challenges,
        private LoginLockout $lockout,
        private UserStateStorage $states,
        private RecoveryCodeService $recovery,
        private TrustedDeviceService $devices,
        private ExternalTokenRemover $externalTokenRemover,
        private TokenResponseExtras $extras,
        private AuditLogger $audit,
        private RequestStack $requestStack,
        private EnrolmentNotification $enrolmentNotification,
        private SupersededEmailMethods $superseded,
    ) {
    }

    /**
     * Consumes the challenge first: whoever loses a parallel race gets an exception and no side effects.
     *
     * @throws ChallengeException consumed
     */
    public function complete(Challenge $c, string $method, bool $rememberDevice): void
    {
        $this->challenges->consume($c);
        $this->lockout->reset($c->userId);
        // Only a real factor becomes preferred; a recovery code is an emergency exit.
        if (in_array($method, [MethodType::Totp->value, MethodType::Email->value], true)) {
            $this->states->setPreferredMethod($c->userId, $method);
        }
        if ($c->purpose === Defaults::PURPOSE_SETUP) {
            $this->finishSetup($c, $method);
        }
        if ($rememberDevice) {
            $this->rememberDevice($c->userId);
        }
        // Same as the 6.7 core password grant (ShopwarePasswordGrantType); a no-op on 6.6.
        $this->externalTokenRemover->remove($c->userId);
    }

    /**
     * Runs after the tokens were issued. After a forced setup the user is told about the new method (audit log +
     * mail); the notifier never throws.
     */
    public function succeeded(Challenge $c, string $method): void
    {
        $this->audit->log(AuditEvent::FactorSucceeded, $this->fields($c->userId, $method));
        if ($c->purpose === Defaults::PURPOSE_SETUP && $c->pendingMethodId !== null) {
            $this->enrolmentNotification->notify($c->userId, $c->pendingMethodId);
        }
    }

    /**
     * The pending method was confirmed by FactorVerifier; the first set of recovery codes replaces any old one. A new
     * e-mail method replaces the user's unusable ones (address changed, undecryptable).
     */
    private function finishSetup(Challenge $c, string $method): void
    {
        $this->extras->setRecoveryCodes($this->recovery->regenerate($c->userId));
        $this->audit->log(AuditEvent::MethodAdded, $this->fields($c->userId, $method));
        if ($method === MethodType::Email->value && $c->pendingMethodId !== null) {
            $this->superseded->removeAfterConfirm($c->userId, $c->pendingMethodId);
        }
    }

    private function rememberDevice(string $userId): void
    {
        $request = $this->requestStack->getMainRequest();
        $token = $this->devices->remember($userId, $request?->headers->get('User-Agent'));
        if ($token === null) {
            return;
        }

        $this->extras->setDeviceToken($token);
        $this->audit->log(AuditEvent::DeviceRemembered, $this->fields($userId, null));
    }

    /**
     * @return array<string, string>
     */
    private function fields(string $userId, ?string $method): array
    {
        $fields = ['user' => $userId];
        if ($method !== null) {
            $fields['method'] = $method;
        }
        $ip = $this->requestStack->getMainRequest()?->getClientIp();
        if ($ip !== null) {
            $fields['ip'] = $ip;
        }

        return $fields;
    }
}
