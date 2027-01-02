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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\CodeMailer;
use MuckiAdmin2FA\Email\EmailAddress;
use MuckiAdmin2FA\Email\EmailCodeHasher;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\SendLimiter;
use MuckiAdmin2FA\Email\SupersededEmailMethods;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Service\Settings;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Twig\Environment;
use Twig\Loader\ArrayLoader;

/**
 * Real EmailCodeService / UsableMethods on in-memory storage for unit tests of the login path. Mails end up in the
 * recording transport; lastCode() reads the code out of the last one.
 */
final class EmailCodeFixture
{
    public const APP_SECRET = 'unit-test-app-secret-unit-test-app-secret-0123456789';

    public readonly RecordingCodeTransport $transport;
    public readonly InMemoryUserDirectory $directory;
    public readonly SecretEncryptor $encryptor;
    /** Passkeys seen by usableMethods(); usable only for the rp of the request in $requests (none by default). */
    public readonly InMemoryPasskeyStorage $passkeys;
    public readonly RequestStack $requests;
    private readonly InMemoryEnrolmentMailSource $source;

    public function __construct(
        private readonly InMemoryChallengeStorage $challenges,
        private readonly InMemoryUserStateStorage $states,
        private readonly MutableClock $clock,
        private readonly AuditLogger $audit,
    ) {
        $this->transport = new RecordingCodeTransport();
        $this->directory = new InMemoryUserDirectory();
        $this->encryptor = new SecretEncryptor(self::APP_SECRET);
        $this->source = new InMemoryEnrolmentMailSource();
        $this->passkeys = new InMemoryPasskeyStorage();
        $this->requests = new RequestStack();
        $this->source->template = new EnrolmentMailTemplate(
            'Code',
            '<p>{{ code }}</p>',
            'Code {{ code }} ({{ validMinutes }})',
            'S'
        );
    }

    public function addUser(string $userId, string $email): void
    {
        $this->directory->add(new UserInfo($userId, 'user-' . $userId, $email, false));
        $this->source->recipients[$userId] = new EnrolmentRecipient($email, 'Anna', 'Admin', 'anna', 'de-DE');
    }

    /**
     * Confirmed (or pending) e-mail method bound to $email, stored like the real setup does.
     */
    public function emailMethod(string $id, string $userId, string $email, bool $confirmed = true): MethodRecord
    {
        $now = $this->clock->now();

        return new MethodRecord(
            $id,
            $userId,
            'email',
            null,
            $this->encryptor->encrypt(EmailAddress::fingerprint($email, self::APP_SECRET)),
            $confirmed ? $now : null,
            null,
            null,
            $now
        );
    }

    public function usableMethods(MethodStorage $methods): UsableMethods
    {
        return new UsableMethods(
            $methods,
            $this->directory,
            $this->encryptor,
            $this->audit,
            self::APP_SECRET,
            $this->passkeys,
            new RelyingPartyResolver($this->requests),
        );
    }

    /**
     * Makes the current request an HTTPS admin request on $host (relying party id = $host).
     */
    public function httpsRequest(string $host = 'admin.test'): void
    {
        $this->requests->push(Request::create('https://' . $host . '/api/_action/mucki-admin-2fa/me'));
    }

    public function superseded(MethodStorage $methods): SupersededEmailMethods
    {
        return new SupersededEmailMethods($methods, $this->usableMethods($methods), $this->directory, $this->audit);
    }

    public function service(SystemConfigService $config): EmailCodeService
    {
        return new EmailCodeService(
            $this->challenges,
            new SendLimiter($this->challenges, $this->states, $this->clock),
            new EmailCodeHasher(self::APP_SECRET),
            $this->mailer($config),
            $this->directory,
            $this->audit,
            $this->clock,
        );
    }

    public function lastCode(): ?string
    {
        if ($this->transport->sent === []) {
            return null;
        }
        $mail = $this->transport->sent[array_key_last($this->transport->sent)];

        return preg_match('/Code (\d{6}) \(/', (string) $mail->getTextBody(), $m) === 1 ? $m[1] : null;
    }

    /**
     * $config must answer core.basicInformation.email (sender); everything else may be null.
     */
    private function mailer(SystemConfigService $config): CodeMailer
    {
        $renderer = new StringTemplateRenderer(
            new Environment(new ArrayLoader()),
            sys_get_temp_dir() . '/mucki-admin-2fa-unit-twig'
        );

        return new CodeMailer($this->transport, $this->source, $renderer, $config, new Settings($config), $this->audit);
    }
}
