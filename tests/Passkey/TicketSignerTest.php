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
namespace MuckiAdmin2FA\tests\Passkey;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\PasskeyException;
use MuckiAdmin2FA\Passkey\RelyingParty;
use MuckiAdmin2FA\Passkey\TicketSigner;
use MuckiAdmin2FA\tests\Support\InMemoryUsedTicketStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use PHPUnit\Framework\TestCase;

final class TicketSignerTest extends TestCase
{
    private const SECRET = 'test-secret-test-secret-test-secret-test-secret-1234567890abcd';
    private const USER_A = '0123456789abcdef0123456789abcdef';
    private const USER_B = 'fedcba9876543210fedcba9876543210';

    private MutableClock $clock;
    private InMemoryUsedTicketStorage $used;
    private TicketSigner $signer;
    private RelyingParty $rp;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2027-01-02 10:00:00', new \DateTimeZone('UTC')));
        $this->used = new InMemoryUsedTicketStorage();
        $this->signer = new TicketSigner(self::SECRET, $this->used, $this->clock);
        $this->rp = new RelyingParty('admin.example', 'https://admin.example');
    }

    public function testIssueOpenConsumeRoundTrip(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_VERIFY, $this->rp, self::USER_A);

        self::assertSame(32, strlen($issued->challenge));
        $open = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_VERIFY, $this->rp, self::USER_A);

        self::assertSame($issued->challenge, $open->challenge);
        self::assertSame(Defaults::TICKET_PURPOSE_VERIFY, $open->purpose);
        self::assertSame(self::USER_A, $open->userId);
        [, $mac] = explode('.', $issued->ticket);
        self::assertSame(hash('sha256', (string) Base64Url::decode($mac)), $open->hash);
        self::assertEquals($this->clock->now()->modify('+300 seconds'), $open->expiresAt);

        $this->signer->consume($open);
        self::assertCount(1, $this->used->rows);
    }

    public function testLoginTicketHasNoUser(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $open = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        self::assertNull($open->userId);
    }

    public function testChallengesAreUnique(): void
    {
        $a = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $b = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        self::assertNotSame($a->challenge, $b->challenge);
        self::assertNotSame($a->ticket, $b->ticket);
    }

    public function testConsumeTwiceFails(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $open = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $this->signer->consume($open);

        $this->assertTicketRejected(fn () => $this->signer->consume($open));
    }

    public function testOpenDoesNotConsume(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        self::assertSame([], $this->used->rows);
    }

    public function testExpiredAfter300Seconds(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        $this->clock->current = $this->clock->current->modify('+299 seconds');
        $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        $this->clock->current = $this->clock->current->modify('+2 seconds');
        $this->assertTicketRejected(
            fn () => $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
        );
    }

    public function testPurposeMismatch(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        $this->assertTicketRejected(
            fn () => $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_VERIFY, $this->rp, null),
        );
    }

    public function testRpMismatch(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $other = new RelyingParty('evil.example', 'https://evil.example');

        $this->assertTicketRejected(
            fn () => $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $other, null),
        );
    }

    public function testUserMismatch(): void
    {
        $verify = $this->signer->issue(Defaults::TICKET_PURPOSE_VERIFY, $this->rp, self::USER_A);
        $login = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        $this->assertTicketRejected(
            fn () => $this->signer->open($verify->ticket, Defaults::TICKET_PURPOSE_VERIFY, $this->rp, self::USER_B),
        );
        $this->assertTicketRejected(
            fn () => $this->signer->open($verify->ticket, Defaults::TICKET_PURPOSE_VERIFY, $this->rp, null),
        );
        $this->assertTicketRejected(
            fn () => $this->signer->open($login->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, self::USER_A),
        );
    }

    public function testOtherSecretRejects(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $other = new TicketSigner('another-secret-another-secret-another-secret-1234567890abcd', $this->used, $this->clock);

        $this->assertTicketRejected(
            fn () => $other->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
        );
    }

    public function testTamperedPayloadOrMac(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        [$payload, $mac] = explode('.', $issued->ticket);

        foreach ([[$this->flip($payload), $mac], [$payload, $this->flip($mac)]] as [$p, $m]) {
            $this->assertTicketRejected(
                fn () => $this->signer->open($p . '.' . $m, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
            );
        }
    }

    public function testExactly300SecondsIsStillValid(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $this->clock->current = $this->clock->current->modify('+300 seconds');

        $open = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);

        self::assertSame($issued->challenge, $open->challenge);
    }

    public function testNonCanonicalSpellingsAreRejected(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        [$payload, $mac] = explode('.', $issued->ticket);
        $variants = [
            $payload . '=.' . $mac,
            $payload . '==.' . $mac,
            $payload . '.' . $mac . '=',
            $payload . '.' . $mac . '==',
            $payload . '=.' . $mac . '=',
        ];
        // 32 MAC bytes = 43 chars; the last char carries 4 unused bits. Same bytes, different spelling.
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $last = strpos($alphabet, substr($mac, -1));
        self::assertNotFalse($last);
        $sibling = substr($mac, 0, -1) . $alphabet[$last ^ 0x01];
        self::assertSame(Base64Url::decode($mac), Base64Url::decode($sibling));
        $variants[] = $payload . '.' . $sibling;

        foreach ($variants as $variant) {
            $this->assertTicketRejected(
                fn () => $this->signer->open($variant, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
            );
        }
    }

    public function testConsumedTicketCannotBeOpenedAgainInAnySpelling(): void
    {
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $open = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $this->signer->consume($open);

        $again = $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        self::assertSame($open->hash, $again->hash);
        $this->assertTicketRejected(fn () => $this->signer->consume($again));
    }

    public function testPayloadSwappedUnderValidMacOfOtherTicket(): void
    {
        $a = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        $b = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null);
        [$payloadA] = explode('.', $a->ticket);
        [, $macB] = explode('.', $b->ticket);

        $this->assertTicketRejected(
            fn () => $this->signer->open($payloadA . '.' . $macB, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
        );
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('garbageProvider')]
    public function testGarbageInput(string $garbage): void
    {
        $this->assertTicketRejected(
            fn () => $this->signer->open($garbage, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function garbageProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'short' => ['a.b'];
        yield 'no dot' => ['abcdef'];
        yield 'two dots' => ['a.b.c'];
        yield '10 kB' => [str_repeat('A', 10240)];
        yield '10 kB with dot' => [str_repeat('A', 5000) . '.' . str_repeat('B', 5000)];
        yield 'invalid alphabet' => ['@@@.###'];
    }

    public function testTicketOver1024CharactersRejectedEvenIfSigned(): void
    {
        $longRp = new RelyingParty(str_repeat('a', 1100), 'https://a');
        $issued = $this->signer->issue(Defaults::TICKET_PURPOSE_LOGIN, $longRp, null);

        self::assertGreaterThan(1024, strlen($issued->ticket));
        $this->assertTicketRejected(
            fn () => $this->signer->open($issued->ticket, Defaults::TICKET_PURPOSE_LOGIN, $longRp, null),
        );
    }

    public function testValidMacOverNonPayloadIsRejected(): void
    {
        $key = hash_hmac('sha256', 'mucki_admin_2fa.passkey_ticket', self::SECRET, true);
        $payload = Base64Url::encode('not json');
        $mac = Base64Url::encode(hash_hmac('sha256', 'not json', $key, true));

        $this->assertTicketRejected(
            fn () => $this->signer->open($payload . '.' . $mac, Defaults::TICKET_PURPOSE_LOGIN, $this->rp, null),
        );
    }

    private function flip(string $base64Url): string
    {
        $raw = Base64Url::decode($base64Url);
        self::assertNotNull($raw);
        $raw[intdiv(strlen($raw), 2)] = chr(ord($raw[intdiv(strlen($raw), 2)]) ^ 0x01);

        return Base64Url::encode($raw);
    }

    private function assertTicketRejected(callable $call): void
    {
        try {
            $call();
            self::fail('Ticket was accepted');
        } catch (PasskeyException $e) {
            self::assertSame(PasskeyException::TICKET, $e->reason);
        }
    }
}
