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
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\PasskeyStorage;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Confirmed methods that may be used right now. An e-mail method stores (encrypted) the fingerprint of the address
 * it was set up for; it is unusable as soon as the user's current address differs (also after a direct SQL change)
 * or is missing, or the stored fingerprint cannot be decrypted (R26: the latter still counts as configured). A passkey
 * is usable only for the relying party (host) of the current HTTPS request it was registered for (spec §3.5/§3.9);
 * otherwise it is OtherHost: configured, not usable.
 *
 * Not readonly: remembers per request which undecryptable methods were already logged (reset by kernel.reset).
 */
final class UsableMethods implements ResetInterface
{
    /** @var array<string, true> method ids already logged as undecryptable in this request */
    private array $reported = [];

    public function __construct(
        private readonly MethodStorage $methods,
        private readonly UserDirectory $users,
        private readonly SecretEncryptor $encryptor,
        private readonly AuditLogger $audit,
        private readonly string $appSecret,
        private readonly PasskeyStorage $passkeys,
        private readonly RelyingPartyResolver $relyingParty,
    ) {
    }

    /**
     * Methods that may be offered and verified.
     *
     * @return list<MethodRecord>
     */
    public function list(string $userId): array
    {
        return $this->filter($userId, static fn (MethodUsability $s): bool => $s === MethodUsability::Usable);
    }

    /**
     * Methods that count as configured for the requirement decision, the status and the recovery code lifecycle:
     * usable ones plus undecryptable e-mail methods (R26). E-mail methods whose address changed do not count.
     *
     * @return list<MethodRecord>
     */
    public function configured(string $userId): array
    {
        return $this->filter($userId, static fn (MethodUsability $s): bool => $s->isConfigured());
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
        return $this->usability($method, $currentEmail) === MethodUsability::Usable;
    }

    /**
     * Undecryptable wins over a changed address: a binding that cannot be read proves nothing about the address.
     */
    public function usability(MethodRecord $method, ?string $currentEmail): MethodUsability
    {
        if ($method->type === MethodType::Passkey->value) {
            return $this->passkeyUsability($method);
        }
        if ($method->type !== MethodType::Email->value) {
            return MethodUsability::Usable;
        }
        try {
            $stored = $this->encryptor->decrypt($method->secret);
        } catch (SecretDecryptionException) {
            $this->reportUndecryptable($method);

            return MethodUsability::Undecryptable;
        }
        if ($currentEmail === null || trim($currentEmail) === '') {
            return MethodUsability::AddressChanged;
        }

        return hash_equals($stored, EmailAddress::fingerprint($currentEmail, $this->appSecret))
            ? MethodUsability::Usable
            : MethodUsability::AddressChanged;
    }

    /**
     * No HTTPS request (CLI, plain HTTP), no credential row or a passkey of another host: OtherHost.
     */
    private function passkeyUsability(MethodRecord $method): MethodUsability
    {
        $rp = $this->relyingParty->current();
        $passkey = $rp === null ? null : $this->passkeys->find($method->id);

        return $passkey !== null && $passkey->rpId === $rp?->id ? MethodUsability::Usable : MethodUsability::OtherHost;
    }

    public function reset(): void
    {
        $this->reported = [];
    }

    /**
     * @param callable(MethodUsability): bool $keep
     *
     * @return list<MethodRecord>
     */
    private function filter(string $userId, callable $keep): array
    {
        $email = null;
        $loaded = false;
        $kept = [];
        foreach ($this->methods->listConfirmed($userId) as $method) {
            if ($method->type === MethodType::Email->value && !$loaded) {
                $email = $this->users->find($userId)?->email;
                $loaded = true;
            }
            if ($keep($this->usability($method, $email))) {
                $kept[] = $method;
            }
        }

        return $kept;
    }

    private function reportUndecryptable(MethodRecord $method): void
    {
        if (isset($this->reported[$method->id])) {
            return;
        }
        $this->reported[$method->id] = true;
        $this->audit->log(AuditEvent::SecretUndecryptable, ['user' => $method->userId, 'method' => $method->type]);
    }
}
