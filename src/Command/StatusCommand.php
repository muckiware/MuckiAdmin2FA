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
namespace MuckiAdmin2FA\Command;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Management\StatusReport;
use MuckiAdmin2FA\Management\UserDirectory;
use MuckiAdmin2FA\Management\UserInfo;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * Overview of the two-factor state of all users or one user. Read-only: never starts a grace period.
 */
#[AsCommand(name: 'mucki:admin-2fa:status', description: 'Shows the two-factor authentication status of administration users')]
final class StatusCommand extends Command
{
    public function __construct(
        private readonly StatusReport $report,
        private readonly UserDirectory $users,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('username', InputArgument::OPTIONAL, 'Only this user');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $username = $input->getArgument('username');
        $list = $this->users->all();
        if (is_string($username) && $username !== '') {
            $user = $this->users->findByUsername($username);
            if ($user === null) {
                $io->error(sprintf('User "%s" not found.', $username));

                return Command::FAILURE;
            }
            $list = [$user];
        }

        $table = new Table($output);
        $table->setHeaders(['Username', 'Admin', '2FA', 'Methoden', 'Exempt', 'Frist bis']);
        foreach ($list as $user) {
            $table->addRow($this->row($user));
        }
        $table->render();

        return Command::SUCCESS;
    }

    /**
     * @return list<string>
     */
    private function row(UserInfo $user): array
    {
        $s = $this->report->status($user->id);
        $state = match (true) {
            $s['configured'] => 'aktiv',
            $s['setupRequired'] => 'Einrichtung erforderlich',
            $s['inGrace'] => 'in Frist',
            default => 'nicht eingerichtet',
        };
        $types = self::types($s['methods']);

        return [
            $user->username,
            $user->admin ? 'ja' : 'nein',
            $state,
            $types === [] ? '-' : implode(', ', $types),
            $s['exempt'] ? 'ja' : 'nein',
            $s['graceEndsAt'] === null ? '-' : substr($s['graceEndsAt'], 0, 10),
        ];
    }

    /**
     * Passkeys as "passkey (N)": the CLI has no request (no relying party), so a passkey is never usable here but
     * always configured; the other types are marked if unusable.
     *
     * @param list<array{type: string, usable: bool}> $methods
     *
     * @return list<string>
     */
    private static function types(array $methods): array
    {
        $types = [];
        $passkeys = 0;
        foreach ($methods as $m) {
            if ($m['type'] === MethodType::Passkey->value) {
                $types[$m['type']] = $m['type'] . ' (' . ++$passkeys . ')';

                continue;
            }
            $label = $m['usable'] ? $m['type'] : $m['type'] . ' (ungültig)';
            $types[$label] = $label;
        }

        return array_values($types);
    }
}
