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
namespace MuckiAdmin2FA\Enrolment;

use Symfony\Component\HttpFoundation\Request;

/**
 * Where and from which client a method was confirmed. Stored with the method (security audit) and shown to the
 * user in the profile, the user detail card and the notification mail.
 */
final readonly class EnrolmentContext
{
    public const VIA_LOGIN_SETUP = 'login_setup';
    public const VIA_PROFILE = 'profile';
    public const USER_AGENT_MAX_LENGTH = 255;

    public function __construct(
        public string $via,
        public ?string $ip,
        public ?string $userAgent,
    ) {
    }

    /**
     * The IP respects the trusted proxies of the shop (Request::getClientIp()); the user agent is cut like the
     * one of the remembered devices.
     */
    public static function fromRequest(?Request $request, string $via): self
    {
        $userAgent = $request?->headers->get('User-Agent');

        return new self(
            $via,
            $request?->getClientIp(),
            $userAgent === null || $userAgent === '' ? null : mb_substr($userAgent, 0, self::USER_AGENT_MAX_LENGTH),
        );
    }
}
