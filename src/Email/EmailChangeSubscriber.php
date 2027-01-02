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
namespace MuckiAdmin2FA\Email;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Persistence\MethodStorage;
use Shopware\Core\Framework\DataAbstractionLayer\Event\EntityWrittenEvent;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\UpdateCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Command\WriteCommand;
use Shopware\Core\Framework\DataAbstractionLayer\Write\Validation\PreWriteValidationEvent;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\User\UserDefinition;
use Shopware\Core\System\User\UserEvents;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Detects DAL changes of user.email (admin UI via API, CLI, system scope). Before the write it remembers the old
 * address of users whose e-mail method is usable with it; after the write (user.written) it notifies when the
 * normalised address really changed. Already unusable methods and changing back produce no notice.
 * The state lives only from one user write to its written event: every write with user commands replaces it, the
 * written event drops it completely (also entries of a failed earlier write), kernel.reset clears it in workers.
 * Never throws, never blocks or rolls back the write; failures are logged with user id and exception class only.
 */
final class EmailChangeSubscriber implements EventSubscriberInterface, ResetInterface
{
    /** @var array<string, string> user id (hex) => address before the write */
    private array $pending = [];

    public function __construct(
        private readonly MethodStorage $methods,
        private readonly UserDirectory $users,
        private readonly UsableMethods $usable,
        private readonly EmailChangeNotifier $notifier,
        private readonly AuditLogger $audit,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            PreWriteValidationEvent::class => 'collect',
            UserEvents::USER_WRITTEN_EVENT => 'written',
        ];
    }

    public function collect(PreWriteValidationEvent $event): void
    {
        $userIds = $this->emailUpdates($event->getCommands());
        if ($userIds === null) {
            return;
        }
        $this->pending = [];
        foreach ($userIds as $userId) {
            $this->remember($userId);
        }
    }

    public function written(EntityWrittenEvent $event): void
    {
        if ($this->pending === []) {
            return;
        }
        $pending = $this->pending;
        $this->pending = [];
        foreach ($event->getIds() as $userId) {
            if (is_string($userId) && isset($pending[$userId])) {
                $this->check($userId, $pending[$userId]);
            }
        }
    }

    public function reset(): void
    {
        $this->pending = [];
    }

    /**
     * @param array<WriteCommand> $commands
     *
     * @return list<string>|null ids of user updates that contain the email field; null if no user command at all
     */
    private function emailUpdates(array $commands): ?array
    {
        $userIds = null;
        foreach ($commands as $command) {
            if ($command->getEntityName() !== UserDefinition::ENTITY_NAME) {
                continue;
            }
            $userIds ??= [];
            $id = $command->getPrimaryKey()['id'] ?? null;
            if (!$command instanceof UpdateCommand || !$command->hasField('email') || !is_string($id)) {
                continue;
            }
            if (strlen($id) === 16) {
                $userIds[] = Uuid::fromBytesToHex($id);
            }
        }

        return $userIds;
    }

    private function remember(string $userId): void
    {
        try {
            $email = null;
            $loaded = false;
            foreach ($this->methods->listConfirmed($userId) as $method) {
                if ($method->type !== MethodType::Email->value) {
                    continue;
                }
                if (!$loaded) {
                    $email = $this->users->find($userId)?->email;
                    $loaded = true;
                }
                if ($email !== null && $this->usable->isUsable($method, $email)) {
                    $this->pending[$userId] = $email;

                    return;
                }
            }
        } catch (\Throwable $e) {
            $this->failed($userId, $e::class);
        }
    }

    private function check(string $userId, string $oldEmail): void
    {
        try {
            $current = (string) $this->users->find($userId)?->email;
            if (EmailAddress::normalise($current) === EmailAddress::normalise($oldEmail)) {
                return;
            }
            $this->notifier->notify($userId, $oldEmail);
        } catch (\Throwable $e) {
            $this->failed($userId, $e::class);
        }
    }

    private function failed(string $userId, string $reason): void
    {
        $this->audit->log(AuditEvent::TechnicalError, ['user' => $userId, 'reason' => $reason]);
    }
}
