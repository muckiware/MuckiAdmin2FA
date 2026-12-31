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

use MuckiAdmin2FA\Management\TwoFactorManager;
use MuckiAdmin2FA\Management\UserDirectory;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * Emergency exit for a locked out user: removes methods, recovery codes, remembered devices and open challenges,
 * and lifts the login lockout. The grace period start is kept.
 */
#[AsCommand(name: 'mucki:admin-2fa:reset', description: 'Resets the two-factor authentication of an administration user')]
final class ResetCommand extends Command
{
    public function __construct(
        private readonly TwoFactorManager $manager,
        private readonly UserDirectory $users,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('username', InputArgument::REQUIRED, 'Username of the administration user');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $username = (string) $input->getArgument('username');
        $user = $this->users->findByUsername($username);
        if ($user === null) {
            $io->error(sprintf('User "%s" not found.', $username));

            return Command::FAILURE;
        }

        $this->manager->reset($user->id, TwoFactorManager::ACTOR_CLI);
        $io->success(sprintf('Two-factor authentication of user "%s" has been reset.', $user->username));

        return Command::SUCCESS;
    }
}
