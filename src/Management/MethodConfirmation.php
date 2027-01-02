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
namespace MuckiAdmin2FA\Management;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Email\SupersededEmailMethods;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Enrolment\EnrolmentNotification;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;

/**
 * The common end of a profile setup (TOTP and e-mail), called after the factor was verified: conditional confirm
 * with the enrolment audit, log, recovery codes for the first method, replaced unusable e-mail methods removed (M3),
 * then the user is notified (never throws).
 */
final readonly class MethodConfirmation
{
    public function __construct(
        private MethodStorage $methods,
        private RecoveryCodeService $recovery,
        private AuditLogger $audit,
        private EnrolmentNotification $enrolmentNotification,
        private UsableMethods $usableMethods,
        private SupersededEmailMethods $superseded,
    ) {
    }

    /**
     * @throws ManagementException 404 if a parallel request confirmed the method first
     *
     * "First" means the user had no usable confirmed method (an e-mail method made unusable by an address change does
     * not count), so a user starting over gets fresh recovery codes.
     *
     * @return list<string> recovery codes if this was the first usable method, [] for further ones
     */
    public function confirm(MethodRecord $method, EnrolmentContext $context): array
    {
        $first = $this->usableMethods->list($method->userId) === [];
        if (!$this->methods->confirm($method->id, $context)) {
            throw ManagementException::notFound();
        }
        $this->audit->log(AuditEvent::MethodAdded, ['user' => $method->userId, 'method' => $method->type]);
        $codes = $first ? $this->recovery->regenerate($method->userId) : [];
        if ($method->type === MethodType::Email->value) {
            $this->superseded->removeAfterConfirm($method->userId, $method->id);
        }
        $this->enrolmentNotification->notify($method->userId, $method->id);

        return $codes;
    }
}
