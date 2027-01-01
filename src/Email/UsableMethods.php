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
use MuckiAdmin2FA\Crypto\SecretDecryptionException;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;

/**
 * Confirmed methods that may be used right now. An e-mail method stores (encrypted) the fingerprint of the address
 * it was set up for; it is unusable as soon as the user's current address differs (also after a direct SQL change),
 * is missing, or the stored fingerprint cannot be decrypted.
 */
final readonly class UsableMethods
{
    public function __construct(
        private MethodStorage $methods,
        private UserDirectory $users,
        private SecretEncryptor $encryptor,
        private AuditLogger $audit,
        private string $appSecret,
    ) {
    }

    /**
     * @return list<MethodRecord>
     */
    public function list(string $userId): array
    {
        $confirmed = $this->methods->listConfirmed($userId);
        if ($confirmed === []) {
            return [];
        }
        $email = null;
        $loaded = false;
        $usable = [];
        foreach ($confirmed as $method) {
            if ($method->type === MethodType::Email->value && !$loaded) {
                $email = $this->users->find($userId)?->email;
                $loaded = true;
            }
            if ($this->isUsable($method, $email)) {
                $usable[] = $method;
            }
        }

        return $usable;
    }

    /**
     * Secret of a new e-mail method for $email: the encrypted fingerprint isUsable() checks against.
     */
    public function binding(string $email): string
    {
        return $this->encryptor->encrypt(EmailAddress::fingerprint($email, $this->appSecret));
    }

    public function isUsable(MethodRecord $method, ?string $currentEmail): bool
    {
        if ($method->type !== MethodType::Email->value) {
            return true;
        }
        if ($currentEmail === null || trim($currentEmail) === '') {
            return false;
        }
        try {
            $stored = $this->encryptor->decrypt($method->secret);
        } catch (SecretDecryptionException) {
            $this->audit->log(AuditEvent::SecretUndecryptable, ['user' => $method->userId, 'method' => $method->id]);

            return false;
        }

        return hash_equals($stored, EmailAddress::fingerprint($currentEmail, $this->appSecret));
    }
}
