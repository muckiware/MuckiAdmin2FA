# Changelog

All notable changes to this project will be documented in this file.

### [0.1.0]
Stage 1: core + authenticator app (TOTP). Shopware 6.6 (PHP 8.3/8.4) and 6.7 (PHP 8.3–8.5),
administration `shopware/administration` or `muckiware/master`.

### Added
- Two-step admin login in the OAuth flow: the `password` grant is replaced (`kernel.request`, priority 127) and
  answers `401 mucki_2fa_required` with a challenge (300 s, 5 attempts, single use) when 2FA applies; the new grant
  `mucki_2fa` exchanges challenge + code for the tokens. `client_credentials`, `refresh_token`, SSO and third-party
  grants are untouched. Password re-confirmation (`scope=user-verified`) with a bearer of the same user needs no
  second factor.
- TOTP (`spomky-labs/otphp`, 30 s, 6 digits, ±1 step, no step reuse), QR code (`bacon/bacon-qr-code`), secrets
  encrypted with sodium secretbox (key derived from `APP_SECRET`).
- 10 single-use recovery codes (`password_hash`), regenerable.
- "Remember this device" (`rememberDeviceDays`, token hash only, last use shown in the profile).
- Policy `off` / `optional` / `required` with a per-user grace period (`gracePeriodDays`, started once, never
  restarted) and forced setup during login.
- Service accounts (exempt flag, privilege `mucki_admin_2fa.exempt`) and emergency reset via user detail
  (privilege `mucki_admin_2fa.reset`) and CLI `mucki:admin-2fa:reset`; overview `mucki:admin-2fa:status`.
  Reset and the service account flag in the user management additionally need a password-confirmed token
  (`scope=user-verified`, verify modal; `403 MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED` otherwise); the CLI is unchanged.
- Per-user lockout: 10 failed second factors in a fixed 15-minute window lock the second step for 15 minutes
  (`429 mucki_2fa_locked`).
- Administration: second login step (incl. forced setup and recovery code view), inactivity re-login hand-over,
  profile tab "Two-factor authentication", 2FA card in the user detail, status badges in the user listing,
  post-login hint; snippets de-DE/en-GB. Login page loader for both admin builds (Webpack 6.6, Vite 6.7/master).
- Admin API below `/api/_action/mucki-admin-2fa/` (`me…`, `users/status`, `users/{id}/reset`, `users/{id}/exempt`,
  `challenge/totp`).
- Enrolment notification: every newly confirmed method (forced setup at login and profile) is stored with date,
  client IP, user agent and path (`confirmed_ip`, `confirmed_user_agent`, `confirmed_via`; idempotent migration),
  logged as `method_enrolled` and mailed to the user (mail template `mucki_admin_2fa.method_enrolled`, de/en,
  sent directly via the core `MailService` after the tokens; failures never break the login). New config
  `notifyOnEnrolment` (default on). Shown in the profile per method and, with `mucki_admin_2fa.reset`, in the user
  detail card (`lastEnrolment` in `users/status`). Uninstall without "keep data" removes the mail template.
- Audit logging via the default logger with MuckiLog context `['muwa', 'admin2fa']` (`var/log/admin2fa.muwa.log`).
- Drift tests that fail when the mirrored core internals change (core grant registration, 6.7
  `ShopwarePasswordGrantType`, League method shapes, OAuth rate-limit keys, `ExternalTokenRemover` wiring).
- CI matrix (GitHub Actions): 6.6 × PHP 8.3/8.4 and 6.7 × PHP 8.3/8.4/8.5 (unit + PHPStan), integration on
  6.6/8.4 and 6.7/8.5.
- Release workflow (`.github/workflows/release.yml`): tag `vX.Y.Z` builds both admin artefacts and attaches the ZIP.
- The release ZIP bundles a mini `vendor/` (otphp, bacon-qr-code, dasprid/enum, constant_time_encoding) for manual
  installs; the project autoloader takes precedence, Composer installs are unaffected.

### Known limitations
- SSO logins, external identity providers and integrations are not covered (by design).
- Changing `APP_SECRET` invalidates the TOTP secrets (recovery code or reset needed).
- A third-party `password` grant registered with priority < 127 would replace this plugin's grant.
- Routes are imported via `routes.xml` (deprecated in 6.7): switch to PHP route config before Shopware 6.8.
- Release builds must contain both admin artefacts (Vite first, then Webpack).
