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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Email\MailTransport;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\RawMessage;

/**
 * The transports are built lazily: a broken mail configuration (invalid emailAgent, broken MAILER_DSN) must not break
 * building the services that depend on the mailer (login), only the send itself.
 */
final class MailTransportTest extends TestCase
{
    public function testConstructingDoesNotBuildTheTransports(): void
    {
        $built = false;

        new MailTransport(static function () use (&$built): TransportInterface {
            $built = true;

            throw new \RuntimeException('invalid mailer configuration');
        });

        static::assertFalse($built);
    }

    public function testSendBuildsTheTransportsAndHandsTheMailOver(): void
    {
        $transport = new class implements TransportInterface {
            /** @var list<RawMessage> */
            public array $sent = [];

            public function send(RawMessage $message, ?Envelope $envelope = null): ?SentMessage
            {
                $this->sent[] = $message;

                return null;
            }

            public function __toString(): string
            {
                return 'recording://';
            }
        };
        $email = (new Email())->from('a@example.test')->to('b@example.test')->text('x');

        (new MailTransport(static fn (): TransportInterface => $transport))->send($email);

        static::assertSame([$email], $transport->sent);
    }

    public function testBuildErrorsSurfaceOnSend(): void
    {
        $mailTransport = new MailTransport(static function (): TransportInterface {
            throw new \RuntimeException('invalid mailer configuration');
        });

        $this->expectException(\RuntimeException::class);

        $mailTransport->send((new Email())->from('a@example.test')->to('b@example.test')->text('x'));
    }
}
