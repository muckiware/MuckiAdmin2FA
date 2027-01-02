<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Passkey;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\UsedTicketStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * Stateless, HMAC-signed passkey tickets. The ticket carries the WebAuthn challenge; the server stores nothing
 * until a login succeeds (then the ticket hash is recorded, single use). Format:
 * base64url(payload) "." base64url(HMAC-SHA256(payload)), payload = JSON [1, purpose, rp id, user id, challenge, exp].
 * Tickets are signed, not encrypted, and must never be logged.
 */
final class TicketSigner
{
    private const VERSION = 1;
    private const MAX_LENGTH = 1024;
    private const CHALLENGE_BYTES = 32;
    private const KEY_CONTEXT = 'mucki_admin_2fa.passkey_ticket';

    public function __construct(
        #[\SensitiveParameter] private readonly string $appSecret,
        private readonly UsedTicketStorage $used,
        private readonly Clock $clock,
    ) {
    }

    public function issue(string $purpose, RelyingParty $rp, ?string $userId): IssuedTicket
    {
        $challenge = random_bytes(self::CHALLENGE_BYTES);
        $expires = $this->clock->now()->getTimestamp() + Defaults::PASSKEY_TICKET_TTL_SECONDS;
        $payload = json_encode(
            [self::VERSION, $purpose, $rp->id, $userId ?? '', Base64Url::encode($challenge), $expires],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        );
        $ticket = Base64Url::encode($payload) . '.' . Base64Url::encode($this->mac($payload));

        return new IssuedTicket($ticket, $challenge);
    }

    /**
     * @throws PasskeyException reason "ticket" for every kind of invalid ticket
     */
    public function open(string $ticket, string $purpose, RelyingParty $rp, ?string $userId): OpenTicket
    {
        [$fields, $macBytes] = $this->verifiedFields($ticket);
        [$version, $ticketPurpose, $rpId, $ticketUser, $challenge, $expires] = $fields;
        if ($version !== self::VERSION || $ticketPurpose !== $purpose || $rpId !== $rp->id
            || $ticketUser !== ($userId ?? '') || $expires < $this->clock->now()->getTimestamp()
        ) {
            throw PasskeyException::ticket();
        }
        $raw = Base64Url::decode($challenge);
        if ($raw === null || strlen($raw) !== self::CHALLENGE_BYTES) {
            throw PasskeyException::ticket();
        }

        return new OpenTicket(
            $raw,
            $ticketPurpose,
            $ticketUser === '' ? null : $ticketUser,
            hash('sha256', $macBytes),
            (new \DateTimeImmutable('@' . $expires))->setTimezone(new \DateTimeZone('UTC')),
        );
    }

    /**
     * @throws PasskeyException if the ticket was already used
     */
    public function consume(OpenTicket $ticket): void
    {
        if (!$this->used->consume($ticket->hash, $ticket->expiresAt, $this->clock->now())) {
            throw PasskeyException::ticket();
        }
    }

    /**
     * Checks length, MAC and canonical spelling first; only then is the payload decoded.
     *
     * @return array{array{int, string, string, string, string, int}, string} fields and the MAC bytes
     */
    private function verifiedFields(string $ticket): array
    {
        if ($ticket === '' || strlen($ticket) > self::MAX_LENGTH) {
            throw PasskeyException::ticket();
        }
        $parts = explode('.', $ticket);
        if (count($parts) !== 2) {
            throw PasskeyException::ticket();
        }
        $payload = Base64Url::decode($parts[0]);
        $mac = Base64Url::decode($parts[1]);
        if ($payload === null || $mac === null || !hash_equals($this->mac($payload), $mac)) {
            throw PasskeyException::ticket();
        }

        // Padding or spare trailing bits would give a second spelling of the same ticket (single-use bypass).
        if (!hash_equals($ticket, Base64Url::encode($payload) . '.' . Base64Url::encode($mac))) {
            throw PasskeyException::ticket();
        }

        return [$this->decodePayload($payload), $mac];
    }

    /**
     * @return array{int, string, string, string, string, int}
     */
    private function decodePayload(string $payload): array
    {
        try {
            $data = json_decode($payload, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw PasskeyException::ticket();
        }
        if (!is_array($data) || !array_is_list($data) || count($data) !== 6
            || !is_int($data[0]) || !is_string($data[1]) || !is_string($data[2])
            || !is_string($data[3]) || !is_string($data[4]) || !is_int($data[5])
        ) {
            throw PasskeyException::ticket();
        }

        return [$data[0], $data[1], $data[2], $data[3], $data[4], $data[5]];
    }

    private function mac(string $payload): string
    {
        $key = hash_hmac('sha256', self::KEY_CONTEXT, $this->appSecret, true);

        return hash_hmac('sha256', $payload, $key, true);
    }
}
