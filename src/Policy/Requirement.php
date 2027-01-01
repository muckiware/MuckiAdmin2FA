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
namespace MuckiAdmin2FA\Policy;

/**
 * What a user has to do with respect to the second factor at login.
 */
enum Requirement
{
    case NotRequired;
    case GraceHint;
    case Challenge;
    case SetupRequired;
}
