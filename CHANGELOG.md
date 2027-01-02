# Changelog

All notable changes to this project will be documented in this file.

### [0.2.0]
Stage 2: code by e-mail as second factor. Shopware 6.6 (PHP 8.3/8.4) and 6.7 (PHP 8.3–8.5).

**Existing shops (0.1.x):** the stored `enabledMethods` stay `["totp"]`; e-mail remains off until the operator
enables "Code by e-mail" in the enabled methods. No update step adds it (nobody gets a weaker method unasked).
New installations default to `["totp","email"]`.

### Added
- New method `email`: a 6-digit code (`random_int`, stored only as HMAC-SHA256 bound to its challenge, single use)
  is mailed to the user's admin address (`user.email`). Usable at login, in the profile and – with
  `allowEmailOnly` – in the forced setup at login. At most one e-mail method per user.
- Instant delivery: the code mail is rendered by the plugin (mail template `mucki_admin_2fa.email_code`, de/en,
  user's admin language) and handed synchronously to the shop's mail transport (`mailer.transports`), bypassing the
  message queue – no worker is needed on the login page. `core.mailerSettings.disableDelivery`, `core.staging` and a
  missing sender mean "not sent" (shown to the user, logged), never silently swallowed. No BCC to
  `core.mailerSettings.deliveryAddress`.
- Failure log guard: for the plugin's code mails only, Symfony's `FailedMessageEvent` is stopped before the core
  `FailedMessageSubscriber` (which would write code and/or address into `log_entry`); the plugin logs
  `email_code_failed` with user id and exception class. Other mails are untouched.
- Send limits: code valid 600 s (never longer than its challenge, login challenges 300 s), resend after 60 s, at most
  5 mails per challenge, and per user 60 s between mails and at most 10 per sliding hour (all challenges and
  purposes). A failed send counts for the 60 s gap only. Verification uses the stage-1 limits (5 attempts per
  challenge, lockout).
- Automatic send with the `401 mucki_2fa_required` when e-mail is the user's only usable method. New payload keys
  `email_hint` (masked address) and, after an automatic send, `email_sent`, `email_resend_in`, `email_error`
  (`throttled` | `send_failed`; `send_failed` also covers disabled delivery).
- Config `allowEmailOnly` (default off): without it, e-mail can only be added by users who already have another
  usable method and the forced setup does not offer it. Switching it off locks nobody out.
- Operator gate for new setups (TOTP and e-mail, profile and forced setup): only methods listed in
  `enabledMethods`. If nothing is offerable in a forced setup, TOTP is offered.
- Address change: an e-mail method is bound to the (encrypted) fingerprint of the address it was confirmed for and
  becomes unusable as soon as `user.email` differs (also after direct SQL changes); the profile shows it as
  "address changed" with "Confirm again". A change via the DAL mails a notice to the **old** address (mail template
  `mucki_admin_2fa.email_changed`, de/en, core `MailService`) and logs `email_method_invalidated`.
- Admin API: `POST challenge/email` (no auth, challenge as permission; `200 {resend_in, email_hint}`),
  `POST me/email`, `POST me/email/{id}/resend`, `POST me/email/{id}/confirm`; error codes
  `MUCKI_ADMIN_2FA__EMAIL_THROTTLED` (429, `meta.retry_after`), `MUCKI_ADMIN_2FA__EMAIL_FAILED` (503),
  `MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED` (403). `me` lists `usable` per method and `emailHint` for e-mail methods,
  plus `emailSetupAllowed`; `users/status` adds `types` (usable method types).
- Administration: method choice with "Send code" and countdown in the login step (6.6 Webpack, 6.7/master Vite),
  e-mail setup in the forced setup and in the profile (incl. re-confirmation), method types in the user detail card
  and in the tooltip of the user listing badge; snippets de-DE/en-GB. CLI `mucki:admin-2fa:status` shows the method types.
- Audit log entries `email_code_sent`, `email_code_throttled`, `email_delivery_disabled`, `email_code_failed`,
  `email_method_invalidated`, `email_change_mail_failed`. Never logged: code, code hash, address, challenge token.
- Migrations: e-mail columns on `mucki_admin_2fa_challenge` and `mucki_admin_2fa_user_state`, the two mail templates
  (removed on uninstall without "keep data").

### Changed
- `configured`, the login and the status count configured methods: usable ones plus e-mail methods whose address
  binding cannot be decrypted (`APP_SECRET` changed). An e-mail method with a changed address does not count. An
  undecryptable e-mail method is never offered or accepted: the login keeps the challenge (empty `methods` for an
  e-mail-only user, the login step then asks for a recovery code) – recovery code or reset, like TOTP with an
  undecryptable secret. Removing the last configured method wipes recovery codes and remembered devices;
  regenerating recovery codes needs a configured method.
- Confirming a new e-mail method (forced setup or profile) removes the user's other unusable e-mail methods
  (address changed, undecryptable; audit `method_removed`), so a user keeps one e-mail method.
- `challenge/totp` honours the operator rule of the forced setup: it refuses (`400 MUCKI_ADMIN_2FA__INVALID_INPUT`)
  when TOTP is not offered (e.g. `enabledMethods` `["email"]` with `allowEmailOnly`).
- `Defaults::IMPLEMENTED_METHODS` is `['totp', 'email']`.

### Known limitations
- E-mail is the weaker factor: whoever controls the mailbox can also reset the admin password (same address).
  Therefore `allowEmailOnly` is off by default.
- The `429` of the challenge and profile routes has no `Retry-After` header (the core passes headers only for
  OAuth errors); use `meta.retry_after`.
- The address change notice is best effort (DAL writes only; sent even if an outer transaction rolls back later).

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
