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
namespace MuckiAdmin2FA\Audit;

/**
 * Security events that are written to the audit log.
 */
enum AuditEvent: string
{
    case MethodAdded = 'method_added';
    case MethodRemoved = 'method_removed';
    case FactorSucceeded = 'factor_succeeded';
    case DeviceRemembered = 'device_remembered';
    case DeviceRevoked = 'device_revoked';
    case FactorFailed = 'factor_failed';
    case ChallengeExhausted = 'challenge_exhausted';
    case UserLockedOut = 'user_locked_out';
    case RecoveryCodeUsed = 'recovery_code_used';
    case RecoveryCodesRegenerated = 'recovery_codes_regenerated';
    case Reset = 'reset';
    case ExemptChanged = 'exempt_changed';
    case SecretUndecryptable = 'secret_undecryptable';
    case TechnicalError = 'technical_error';
    case MethodEnrolled = 'method_enrolled';
    case EnrolmentMailSent = 'enrolment_mail_sent';
    case EnrolmentMailSkipped = 'enrolment_mail_skipped';
    case EnrolmentMailFailed = 'enrolment_mail_failed';
    case EmailCodeSent = 'email_code_sent';
    case EmailCodeThrottled = 'email_code_throttled';
    case EmailDeliveryDisabled = 'email_delivery_disabled';
    case EmailCodeFailed = 'email_code_failed';
    case EmailMethodInvalidated = 'email_method_invalidated';
    case EmailChangeMailFailed = 'email_change_mail_failed';
    case PasskeyLogin = 'passkey_login';
    case PasskeyLoginFailed = 'passkey_login_failed';
    case PasskeyCounterMismatch = 'passkey_counter_mismatch';
    case PasskeyVerified = 'passkey_verified';

    /**
     * PSR-3 level method name.
     */
    public function level(): string
    {
        return match ($this) {
            self::MethodAdded,
            self::MethodRemoved,
            self::FactorSucceeded,
            self::DeviceRemembered,
            self::DeviceRevoked,
            self::MethodEnrolled,
            self::EnrolmentMailSent,
            self::EnrolmentMailSkipped,
            self::EmailCodeSent,
            self::EmailMethodInvalidated,
            self::PasskeyLogin,
            self::PasskeyVerified => 'info',
            self::FactorFailed,
            self::ChallengeExhausted,
            self::UserLockedOut,
            self::RecoveryCodeUsed,
            self::RecoveryCodesRegenerated,
            self::Reset,
            self::ExemptChanged,
            self::EmailCodeThrottled,
            self::EmailDeliveryDisabled,
            self::PasskeyLoginFailed => 'warning',
            self::SecretUndecryptable,
            self::TechnicalError,
            self::EnrolmentMailFailed,
            self::EmailCodeFailed,
            self::EmailChangeMailFailed,
            self::PasskeyCounterMismatch => 'error',
        };
    }
}
