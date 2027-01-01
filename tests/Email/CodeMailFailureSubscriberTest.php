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

use MuckiAdmin2FA\Email\CodeMailFailureSubscriber;
use MuckiAdmin2FA\Email\TwoFactorCodeEmail;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Mailer\Event\FailedMessageEvent;
use Symfony\Component\Mime\Email;

final class CodeMailFailureSubscriberTest extends TestCase
{
    public function testStopsPropagationForCodeMails(): void
    {
        $event = new FailedMessageEvent(new TwoFactorCodeEmail(), new \RuntimeException('smtp down'));

        (new CodeMailFailureSubscriber())->onFailedMessage($event);

        static::assertTrue($event->isPropagationStopped());
    }

    public function testLeavesOtherMailsAlone(): void
    {
        $event = new FailedMessageEvent(new Email(), new \RuntimeException('smtp down'));

        (new CodeMailFailureSubscriber())->onFailedMessage($event);

        static::assertFalse($event->isPropagationStopped());
    }

    public function testRunsBeforeTheCoreSubscriber(): void
    {
        $events = CodeMailFailureSubscriber::getSubscribedEvents();

        static::assertSame([FailedMessageEvent::class => ['onFailedMessage', 100]], $events);
        static::assertGreaterThan(0, CodeMailFailureSubscriber::PRIORITY, 'core subscriber has priority 0');
    }

    public function testCoreLevelListenerIsNotReachedForCodeMailsOnly(): void
    {
        $dispatcher = new EventDispatcher();
        $dispatcher->addSubscriber(new CodeMailFailureSubscriber());
        $reached = [];
        $coreLike = static function (FailedMessageEvent $event) use (&$reached): void {
            $reached[] = $event->getMessage()::class;
        };
        $dispatcher->addListener(FailedMessageEvent::class, $coreLike);

        $dispatcher->dispatch(new FailedMessageEvent(new TwoFactorCodeEmail(), new \RuntimeException('x')));
        $dispatcher->dispatch(new FailedMessageEvent(new Email(), new \RuntimeException('x')));

        static::assertSame([Email::class], $reached);
    }
}
