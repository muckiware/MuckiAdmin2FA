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
namespace MuckiAdmin2FA\Email;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Persistence\MethodStorage;

/**
 * After a new e-mail method was confirmed (forced setup via the mucki_2fa grant, or the profile): removes the user's
 * other confirmed e-mail methods that are not usable - bound to an old address, or undecryptable (R26). The new
 * method replaces them, so a user keeps at most one e-mail method. A usable one is never touched.
 */
final readonly class SupersededEmailMethods
{
    public function __construct(
        private MethodStorage $methods,
        private UsableMethods $usableMethods,
        private UserDirectory $users,
        private AuditLogger $audit,
    ) {
    }

    public function removeAfterConfirm(string $userId, string $confirmedId): void
    {
        $email = null;
        $loaded = false;
        foreach ($this->methods->listConfirmed($userId) as $method) {
            if ($method->type !== MethodType::Email->value || $method->id === $confirmedId) {
                continue;
            }
            if (!$loaded) {
                $email = $this->users->find($userId)?->email;
                $loaded = true;
            }
            if ($this->usableMethods->isUsable($method, $email)) {
                continue;
            }
            $this->methods->delete($userId, $method->id);
            $this->audit->log(AuditEvent::MethodRemoved, ['user' => $userId, 'method' => $method->type]);
        }
    }
}
