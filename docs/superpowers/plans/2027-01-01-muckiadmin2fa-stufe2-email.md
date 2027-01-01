# MuckiAdmin2FA Stufe 2 (E-Mail-Code) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admins can use a 6-digit code sent to their admin e-mail address as second factor (login, profile setup, forced setup when allowed), delivered instantly without a message worker.

**Architecture:** A new `src/Email/` area holds everything e-mail specific: address normalisation/hash/mask, code hashing, send limits, an instant mailer that renders the plugin's own mail template and hands a marker `Email` subclass straight to the shop transport (`mailer.transports`), a `FailedMessageEvent` listener that keeps those mails out of the core log, and `EmailCodeService` orchestrating send/verify. `UsableMethods` replaces direct `listConfirmed()` calls so an e-mail method whose address changed is ignored everywhere. Login (`LoginGate`, `FactorVerifier`, `TwoFactorCompletion`), the challenge routes, the profile and the admin UI are extended; stage 1 behaviour for TOTP is unchanged.

**Tech Stack:** PHP 8.3–8.5, Shopware 6.6/6.7 (DBAL, `StringTemplateRenderer`, Symfony Mailer transport/events), League OAuth2 8/9, admin JS (Webpack 6.6, Vite 6.7/master), PHPUnit 11.

**Spec:** `docs/superpowers/specs/2027-01-01-muckiadmin2fa-stufe2-email-design.md` (builds on `docs/superpowers/specs/2026-12-31-muckiadmin2fa-design.md`). Read both; `CLAUDE.md` holds the stage-1 rulings.

## Global Constraints

- Namespace `MuckiAdmin2FA\`; `declare(strict_types=1)`, `final`/`readonly` by default, max 30 lines per method, max 4 parameters (constructors excepted), early returns.
- Shopware 6.6 and 6.7, PHP 8.3–8.5; every task's tests must pass in sw67 (6.7) and the integration suite also in sw66 (6.6, plugin copy, rsync command in CLAUDE.md).
- Code: 6 digits from `random_int`, valid 10 minutes (but never longer than its challenge), stored only as HMAC-SHA256 hash, compared with `hash_equals`, single use.
- Send limits: resend ≥ 60 s; ≤ 5 mails per challenge; per user ≥ 60 s between code mails (all challenges/purposes) and ≤ 10 code mails per sliding hour. A failed send counts for the 60 s, not for the 5/10 counters nor as a failed attempt.
- Verify limits unchanged: 5 attempts per challenge (reserved before checking), lockout after 10 failures in 15 min.
- Code mails: sent synchronously via the transport, never via the message bus; no BCC to `core.mailerSettings.deliveryAddress`; `core.mailerSettings.disableDelivery` true or `core.staging` true → no send, user sees "could not be sent".
- Never log code, code hash, e-mail address or challenge token. Log context always `Defaults::DEFAULT_LOGGER_CONFIG`.
- New config: `allowEmailOnly` (bool, default false); `enabledMethods` gets option `email`, default `["totp","email"]`; stored values of existing shops are not changed.
- `Defaults::IMPLEMENTED_METHODS = ['totp', 'email']`; forced setup with nothing offerable falls back to `['totp']`.
- Response/error codes: `mucki_2fa_email_throttled` (429, `retry_after`), `mucki_2fa_email_failed` (503); 401 payload adds `email_hint`, `email_sent`, `email_resend_in`, `email_error` (`send_failed` | `throttled`).
- Mail template types `mucki_admin_2fa.email_code` and `mucki_admin_2fa.email_changed` (de/en), removed on uninstall without keepUserData.
- The user commits; implementers and reviewers do not commit (the controller takes snapshot commits on `refs/snapshots/…` only, see memory "Pause nach jedem Plan-Task").
- Tests only via `ddev exec` after `ddev mutagen sync`; PHPUnit providers `static`; new unit test files go into `phpunit.unit.xml`.

## Review Focus

1. Login with e-mail as the only method twice within 60 s (second password login) → no second mail, 401 carries `email_sent:false`, `email_error:"throttled"`, `email_resend_in>0` — test in Task 5.
2. E-mail method whose address was changed by direct SQL (no DAL event) → not offered at login, user with policy `required` gets `setup_required` — test in Task 4 (`UsableMethods`) and Task 5 (LoginGate).
3. Code entered after a resend → the old code is rejected, the new one works once; a second use of the same code fails — test in Task 4.
4. Transport throws → admin sees `mucki_2fa_email_failed`, no `log_entry` row containing the address or code (6.6 and 6.7), the challenge's code hash is cleared — test in Task 3 and Task 6.
5. Setup challenge with `enabledMethods=["email"]`, `allowEmailOnly=false` → methods `["totp"]`, `/challenge/email` refuses — test in Task 5 and Task 6.

---

### Task 1: Schema, constants and storage extensions

**Files:**
- Create: `src/Migration/Migration1798887600EmailCode.php`
- Modify: `src/Core/Defaults.php`, `src/Persistence/ChallengeRecord.php`, `ChallengeStorage.php`, `ChallengeRepository.php`, `UserState.php`, `UserStateStorage.php`, `UserStateRepository.php`, `src/Challenge/ChallengeService.php`, `tests/Support/InMemoryChallengeStorage.php`, `tests/Support/InMemoryUserStateStorage.php`
- Test: `tests/Integration/Persistence/RepositoriesTest.php`, `tests/Challenge/ChallengeServiceTest.php`, `tests/Integration/UninstallTest.php`

**Interfaces:**
- Produces:
  - Defaults: `EMAIL_CODE_TTL_SECONDS = 600`, `EMAIL_CODE_DIGITS = 6`, `EMAIL_RESEND_SECONDS = 60`, `EMAIL_MAX_SENDS_PER_CHALLENGE = 5`, `EMAIL_MAX_SENDS_PER_HOUR = 10`, `PURPOSE_PROFILE = 'profile'`, `OAUTH_ERROR_EMAIL_THROTTLED = 'mucki_2fa_email_throttled'`, `OAUTH_ERROR_EMAIL_FAILED = 'mucki_2fa_email_failed'`. (`IMPLEMENTED_METHODS` changes in Task 5.)
  - `ChallengeRecord` gains `?string $emailCodeHash, ?\DateTimeImmutable $emailCodeExpiresAt, int $emailSendCount, ?\DateTimeImmutable $emailLastSentAt` (appended, defaults null/0).
  - `ChallengeStorage::reserveEmailSend(string $id, \DateTimeImmutable $now, int $minGapSeconds, int $maxSends): bool` — conditional UPDATE: unconsumed, `email_send_count < max`, `email_last_sent_at` null or ≤ now−gap; increments count, sets last_sent_at.
  - `ChallengeStorage::storeEmailCode(string $id, string $hash, \DateTimeImmutable $expiresAt): void`
  - `ChallengeStorage::clearEmailCode(string $id): void`
  - `ChallengeStorage::consumeEmailCode(string $id, string $hash, \DateTimeImmutable $now): bool` — conditional UPDATE that nulls the hash only if it equals `$hash` and is not expired (single use). The in-memory fake uses `hash_equals`.
  - `ChallengeStorage::findOpenByPendingMethod(string $userId, string $methodId): ?ChallengeRecord`
  - `UserState` gains `?\DateTimeImmutable $emailLastSentAt, ?\DateTimeImmutable $emailWindowStartedAt, int $emailWindowCount`.
  - `UserStateStorage::reserveEmailSend(string $userId, \DateTimeImmutable $now, int $minGapSeconds, int $maxPerHour): bool` — ensures the row, then one conditional UPDATE: gap respected, window (3600 s) reset if expired, count < max; increments.
  - `UserStateStorage::markEmailSendAttempt(string $userId, \DateTimeImmutable $now): void` — sets only `email_last_sent_at` (used after a failed send: counts for the gap, not the counter). Same for challenges: `ChallengeStorage::releaseEmailSend(string $id): void` decrements `email_send_count` (min 0), keeping `email_last_sent_at`.
  - `ChallengeService::issue(string $userId, string $clientId, array $scopes, string $purpose, int $ttlSeconds = Defaults::CHALLENGE_TTL_SECONDS): IssuedChallenge`; `Challenge` gains `\DateTimeImmutable $expiresAt` (appended) so the code TTL can be capped.

- [ ] **Step 1:** Extend `RepositoriesTest` with: `testReserveEmailSendRespectsGapAndMax` (5 successful reservations 60 s apart, 6th false; a reservation 59 s after the last false), `testConsumeEmailCodeIsSingleUseAndExpires` (right hash true once then false; wrong hash false; after `expiresAt` false), `testClearAndReleaseEmailSend`, `testFindOpenByPendingMethodIgnoresConsumed`, `testUserReserveEmailSendSlidingHour` (10 reservations 61 s apart true, 11th false, after window start + 3600 s true again; reservation 30 s after the last false), `testMarkEmailSendAttemptOnlySetsGap`. Extend `ChallengeServiceTest` with `testIssueUsesGivenTtl` (600 → expiresAt = now + 600) and `testResolveExposesExpiresAt`. Extend `UninstallTest` so the new columns vanish with the tables (no extra cleanup needed; assert the migration is idempotent by running it twice).
- [ ] **Step 2:** Run `ddev mutagen sync && ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA --filter 'RepositoriesTest|UninstallTest'"` and the unit suite — expected FAIL (unknown methods/columns).
- [ ] **Step 3:** Migration `1798887600` adds, idempotently via `information_schema` like `Migration1798801200EnrolmentAudit`: challenge `email_code_hash CHAR(64) NULL`, `email_code_expires_at DATETIME(3) NULL`, `email_send_count INT NOT NULL DEFAULT 0`, `email_last_sent_at DATETIME(3) NULL`; user_state `email_last_sent_at DATETIME(3) NULL`, `email_window_started_at DATETIME(3) NULL`, `email_window_count INT NOT NULL DEFAULT 0`. Implement the storage methods in repositories and in-memory fakes, the constants, `issue(…, $ttlSeconds)` and `Challenge::$expiresAt`.
- [ ] **Step 4:** Re-run Step 2 commands plus PHPStan — expected PASS (unit + integration green, PHPStan OK).
- [ ] **Step 5:** Stop for the user's review (no commit).

### Task 2: Address, code hashing and send limits

**Files:**
- Create: `src/Email/EmailAddress.php`, `src/Email/EmailCodeHasher.php`, `src/Email/SendLimiter.php`, `src/Email/SendPermit.php`
- Modify: `src/Resources/config/services.xml`, `phpunit.unit.xml`
- Test: `tests/Email/EmailAddressTest.php`, `tests/Email/EmailCodeHasherTest.php`, `tests/Email/SendLimiterTest.php`

**Interfaces:**
- Consumes: Task 1 storage methods.
- Produces:
  - `EmailAddress::normalise(string $email): string` (trim + `mb_strtolower`), `EmailAddress::mask(string $email): string`, `EmailAddress::fingerprint(string $email, string $secret): string` (HMAC-SHA256 hex of the normalised address).
  - `EmailCodeHasher::__construct(string $appSecret)` (`%env(APP_SECRET)%`); `generate(): string` (6 digits, leading zeros kept); `hash(string $challengeId, string $code): string` (HMAC-SHA256 with key `hash_hmac('sha256', 'mucki_admin_2fa.email_code', $appSecret, true)` over `challengeId . '|' . code`).
  - `SendPermit` (readonly): `bool $allowed`, `int $retryAfterSeconds`.
  - `SendLimiter::reserve(string $challengeId, string $userId): SendPermit` — reserves on challenge AND user; if the user reservation fails after the challenge one succeeded, releases the challenge reservation. `retryAfterSeconds` = max of both remaining waits (0 when allowed); challenge exhausted (5) → `allowed=false`, `retryAfterSeconds=0`. `SendLimiter::release(string $challengeId, string $userId): void` — after a failed send (challenge `releaseEmailSend`, user `markEmailSendAttempt` semantics: counter back, gap kept). `SendLimiter::resendIn(string $challengeId, string $userId): int` for payloads.

- [ ] **Step 1:** Tests:
  - `EmailAddressTest`: `mask('t.freyda@example.org') === 't***@example.org'`; `mask('a@b.de') === 'a***@b.de'`; `mask('kaputt') === '***'`; `normalise(' A@B.DE ') === 'a@b.de'`; fingerprint equal for `A@b.de`/`a@B.de `, different for different secrets.
  - `EmailCodeHasherTest`: `generate()` matches `/^\d{6}$/` over 200 runs (leading zeros kept); `hash` differs per challenge id and per secret, equal for equal input.
  - `SendLimiterTest` (in-memory storages + `MutableClock`): first reserve allowed; second after 30 s → not allowed, retry 30; 5 per challenge then `allowed=false, retry 0`; user limit across two challenges (second challenge 10 s after first → retry 50); 10 per hour across challenges → 11th denied with retry = seconds until window end; `release` after failure → counter unchanged vs. before, next reserve within 60 s still denied.
- [ ] **Step 2:** Run unit suite — expected FAIL (classes missing).
- [ ] **Step 3:** Implement the four classes, register services (`EmailCodeHasher` and `SendLimiter` private, autowire off like the rest of services.xml), add test files to `phpunit.unit.xml`.
- [ ] **Step 4:** Unit suite + PHPStan — expected PASS.
- [ ] **Step 5:** Stop for review.

### Task 3: Instant code mailer, mail templates, failure-log guard

**Files:**
- Create: `src/Email/TwoFactorCodeEmail.php` (extends `Symfony\Component\Mime\Email`, marker only), `src/Email/CodeMailer.php`, `src/Email/CodeMailResult.php` (enum `Sent|Disabled|NoRecipient|NoTemplate|Failed`), `src/Email/CodeMailFailureSubscriber.php`, `src/Email/MailTransport.php` (thin public service wrapping `mailer.transports`, seam for tests), `src/Migration/Migration1798887660EmailMailTemplates.php`, `src/Migration/Mail/EmailCodeMail.php`, `src/Migration/Mail/EmailChangedMail.php`
- Modify: `src/MuckiAdmin2FA.php` (uninstall removes both new types), `src/Resources/config/services.xml`, `src/Audit/AuditEvent.php`, `src/Enrolment/DbalEnrolmentMailSource.php` (template lookup by type name parameter instead of the fixed enrolment type; keep the enrolment default)
- Test: `tests/Email/CodeMailerTest.php`, `tests/Email/CodeMailFailureSubscriberTest.php`, `tests/Integration/Email/CodeMailerTest.php`, `tests/OAuth/CoreDriftTest.php`, `tests/Integration/OAuth/CoreWiringDriftTest.php`, `tests/Integration/UninstallTest.php`

**Interfaces:**
- Consumes: `EnrolmentMailSource::recipient()` and `template()` (extended by a `string $typeName` parameter, default the enrolment type).
- Produces:
  - `MailTransport::send(Email $email): void` (throws on transport errors).
  - `CodeMailer::send(string $userId, string $code, int $validMinutes): CodeMailResult` — never throws. Steps: disabled check (`core.mailerSettings.disableDelivery`, `core.staging`) → `Disabled` + `email_delivery_disabled` warning; recipient with non-empty email else `NoRecipient`; template `mucki_admin_2fa.email_code` in the user's admin locale (fallback system language) else `NoTemplate`; render subject, HTML (`htmlEscape: true`) and plain (`false`) with `StringTemplateRenderer::render()` and `Context::createDefaultContext()`; template variables exactly `firstName`, `lastName`, `username`, `code`, `validMinutes`, `shopName`; sender address `core.basicInformation.email`, fallback `core.mailerSettings.senderAddress`, name = shop name (Settings) or template sender name; build `TwoFactorCodeEmail` (no BCC), `MailTransport::send`; success → `Sent` (the caller logs `email_code_sent` with the purpose); any `\Throwable` → `Failed` + `email_code_failed` error (user id + exception class).
  - `AuditEvent` cases: `EmailCodeSent`, `EmailCodeThrottled`, `EmailDeliveryDisabled`, `EmailCodeFailed`, `EmailMethodInvalidated` with log names `email_code_sent`, `email_code_throttled`, `email_delivery_disabled`, `email_code_failed`, `email_method_invalidated` (levels info/warning/warning/error/info).
  - `CodeMailFailureSubscriber`: listens to `Symfony\Component\Mailer\Event\FailedMessageEvent` with priority `100` (core subscriber has 0); if `$event->getMessage() instanceof TwoFactorCodeEmail` → `$event->stopPropagation()`; nothing else (CodeMailer logs).
  - Mail template types `mucki_admin_2fa.email_code` and `mucki_admin_2fa.email_changed`, created like `Migration1798801260EnrolmentMailTemplate` (existing rows never changed). Copy for `email_code` (de): subject „Dein Anmeldecode für {{ shopName }}“, body with the code prominent, „gültig für {{ validMinutes }} Minuten“, „Du hast keinen Code angefordert? Dann kennt jemand Dein Passwort. Ändere es sofort und informiere Deinen Administrator.“; en equivalent. `email_changed` variables `firstName`, `lastName`, `username`, `changedAtUtc`, `shopName`; copy: address changed, e-mail 2FA disabled, „Warst Du das nicht? Wende Dich sofort an Deinen Administrator.“ No new address in the mail.

- [ ] **Step 1:** Tests:
  - Unit `CodeMailerTest` (fake `MailTransport` recording/throwing, in-memory mail source, fake `SystemConfigService` via the existing test pattern, real `StringTemplateRenderer` if constructible, else a stub renderer): sent mail is `TwoFactorCodeEmail`, `To` is the user address, `Bcc` empty even with `deliveryAddress` set, HTML contains the code, subject rendered; `disableDelivery=true` → `Disabled`, transport not called; `core.staging=true` → `Disabled`; user without email → `NoRecipient`; transport throws → `Failed` and the log record contains neither the code nor the address (`RecordingLogger`).
  - Unit `CodeMailFailureSubscriberTest`: stops propagation for `TwoFactorCodeEmail`, not for a plain `Email`; subscribed priority > 0.
  - Integration `CodeMailerTest`: dispatch `new FailedMessageEvent(new TwoFactorCodeEmail(...with code 123456 and address x@example.org), new \RuntimeException('smtp down'))` on `event_dispatcher` → `log_entry` has no row containing `123456` or `x@example.org`; the same for a plain `Email` → core still writes its row (proves only our mails are swallowed). Also: template of both types exists in de and en after install.
  - Drift tests: core `FailedMessageSubscriber::getSubscribedEvents()` is `[FailedMessageEvent::class => 'logEvent']` (priority 0) in the running version; `MailSender::DISABLE_MAIL_DELIVERY === 'core.mailerSettings.disableDelivery'`; `SetupStagingEvent::CONFIG_FLAG === 'core.staging'`; `StringTemplateRenderer::render` has parameters `(string, array, Context, bool)`; service `mailer.transports` exists and implements `TransportInterface` (integration).
  - `UninstallTest`: both new types and their templates are removed without keepUserData, kept with it.
- [ ] **Step 2:** Run unit + integration filter `CodeMailer|CoreDrift|CoreWiringDrift|Uninstall` — expected FAIL.
- [ ] **Step 3:** Implement; register `CodeMailFailureSubscriber` as `kernel.event_subscriber`; `MailTransport` public (tests replace it with `static::getContainer()->set()`).
- [ ] **Step 4:** Same runs in sw67 and (integration) sw66 — expected PASS; PHPStan OK.
- [ ] **Step 5:** Stop for review.

### Task 4: EmailCodeService and UsableMethods

**Files:**
- Create: `src/Email/EmailCodeService.php`, `src/Email/SendOutcome.php`, `src/Email/UsableMethods.php`
- Modify: `src/Policy/RequirementEvaluator.php`, `src/Resources/config/services.xml`, `phpunit.unit.xml`
- Test: `tests/Email/EmailCodeServiceTest.php`, `tests/Email/UsableMethodsTest.php`, `tests/Policy/RequirementEvaluatorTest.php`

**Interfaces:**
- Consumes: Tasks 1–3 (`SendLimiter`, `EmailCodeHasher`, `CodeMailer`, `ChallengeStorage` email methods, `UserDirectory::find()->email`, `EmailAddress::fingerprint`).
- Produces:
  - `SendOutcome` (readonly): `string $status` (`sent` | `throttled` | `failed`), `int $resendIn`, `?string $emailHint`.
  - `EmailCodeService::send(Challenge $c): SendOutcome` — `SendLimiter::reserve`; denied → `throttled` (+ `email_code_throttled` warning); sent → `email_code_sent` info with user id and purpose (`login` | `setup` | `profile`); generate code, store hash with `expiresAt = min(now + EMAIL_CODE_TTL_SECONDS, $c->expiresAt)` (replaces any previous code); `CodeMailer::send`; anything but `Sent` → `clearEmailCode`, `SendLimiter::release`, status `failed`. `resendIn` from `SendLimiter::resendIn` after the attempt.
  - `EmailCodeService::verify(Challenge $c, string $code): bool` — trims, rejects non-6-digit input without a DB write, else `consumeEmailCode($c->id, hash, now)`.
  - `EmailCodeService::hint(string $userId): ?string` — masked current address or null.
  - `UsableMethods::list(string $userId): list<MethodRecord>` — confirmed methods minus e-mail methods whose stored fingerprint (decrypted `secret`) ≠ fingerprint of the user's current email (or user without email, or undecryptable secret → unusable, audit `SecretUndecryptable`). `UsableMethods::isUsable(MethodRecord $m, ?string $currentEmail): bool`.
  - `RequirementEvaluator` uses `UsableMethods::list()` instead of `MethodStorage::listConfirmed()`.

- [ ] **Step 1:** Tests:
  - `EmailCodeServiceTest`: send stores a hash and the mail contains the code (recording mailer fake); resend after 60 s → old code fails `verify`, new succeeds once, second `verify` same code false (Review Focus 3); code expiry capped at challenge expiry (challenge expires in 300 s → after 301 s verify false); mailer `Failed` → status `failed`, no hash stored, immediate retry → `throttled` with resendIn ≈ 60; `verify('12a456')` false without touching storage; exhausted challenge (5 sends) → `throttled`, resendIn 0.
  - `UsableMethodsTest`: TOTP always usable; e-mail method usable with matching address (case/whitespace-insensitive); unusable after address change (Review Focus 2), without address, with undecryptable secret.
  - `RequirementEvaluatorTest`: user whose only method is an e-mail method with changed address under policy `required` and expired grace → `SetupRequired`.
- [ ] **Step 2:** Unit suite — expected FAIL.
- [ ] **Step 3:** Implement and wire.
- [ ] **Step 4:** Unit + integration suites + PHPStan — expected PASS (existing tests unchanged).
- [ ] **Step 5:** Stop for review.

### Task 5: Login with e-mail (config, LoginGate, grant, payload)

**Files:**
- Modify: `src/Core/Defaults.php` (`IMPLEMENTED_METHODS = ['totp', 'email']`), `src/Resources/config/config.xml`, `src/Service/Settings.php`, `src/OAuth/LoginGate.php`, `src/OAuth/LoginDecision.php`, `src/OAuth/TwoFactorRequiredException.php`, `src/Factor/FactorVerifier.php`, `src/OAuth/TwoFactorCompletion.php`, `src/OAuth/TwoFactorGrant.php`, `src/Resources/config/services.xml`
- Test: `tests/OAuth/LoginGateTest.php` (create if the gate is only covered indirectly), `tests/Factor/FactorVerifierTest.php`, `tests/Service/SettingsTest.php`, `tests/Integration/OAuth/PasswordGrantTest.php`, `tests/Integration/OAuth/TwoFactorGrantTest.php`

**Interfaces:**
- Consumes: `UsableMethods::list`, `EmailCodeService::send/verify/hint`.
- Produces:
  - `Settings::isEmailOnlyAllowed(): bool` (default false). config.xml: option `email` („Code per E-Mail“ / "Code by e-mail") in `enabledMethods`, default `["totp","email"]`; bool `allowEmailOnly` with de/en label and help text naming the weakness (mailbox = password-reset channel), that switching it off never locks anyone out, and that with only e-mail enabled and `allowEmailOnly` off a forced setup offers TOTP.
  - `Settings::getEnabledMethods()` keeps its fallback `[Totp]` for non-array values (old shops with `["totp"]` stay as they are).
  - `LoginDecision` gains `?SendOutcome $email` (appended, default null).
  - `LoginGate::loginChallenge` builds types from `UsableMethods::list`; if `email` is in the types → `email_hint`; if `email` is the only type → auto `EmailCodeService::send` on the new challenge. `preferred_method` may be `email`.
  - `LoginGate::setupChallenge` offers `enabledMethods ∩ IMPLEMENTED_METHODS`, minus `email` unless `isEmailOnlyAllowed()`; empty → `['totp']`.
  - 401 payload adds `email_hint` (string|null), and when an auto send happened `email_sent` (bool), `email_resend_in` (int), `email_error` (`send_failed`|`throttled`, only if not sent).
  - `FactorVerifier` accepts `method=email`: login purpose → `EmailCodeService::verify` on the challenge, only if the user has a usable e-mail method; setup purpose → pending method of type `email` + `verify`, then `MethodStorage::confirm` with `VIA_LOGIN_SETUP` (like `matchesPending`). `loggableMethod` includes `email`. Attempt reservation and lockout unchanged.
  - `TwoFactorGrant` rejects challenges with purpose `profile` (`invalid_grant`).
  - `TwoFactorCompletion::complete` sets preferred method also for `email`.

- [ ] **Step 1:** Tests:
  - `SettingsTest`: `isEmailOnlyAllowed` null → false, true → true; `getEnabledMethods(["totp","email"])` → both.
  - `LoginGateTest`: user with TOTP+email → methods both, `email_hint` set, no mail sent; only email → one mail sent, `email` decision `sent`; only email, second login within 60 s → `throttled`, resendIn > 0, no second mail (Review Focus 1); setup with `enabledMethods=["email"]`, `allowEmailOnly=false` → `["totp"]` (Review Focus 5); with `allowEmailOnly=true` → `["email"]`; e-mail method with changed address is not offered (Review Focus 2).
  - `FactorVerifierTest`: right e-mail code → Ok; wrong → Invalid, failure registered; `email` for a user without usable e-mail method → Invalid; setup purpose confirms the pending e-mail method with `login_setup`.
  - Integration `PasswordGrantTest`: 401 payload fields for auto send (recording `MailTransport`); transport failing → `email_sent:false`, `email_error:"send_failed"`, no `log_entry` with the address.
  - Integration `TwoFactorGrantTest`: full login with the code taken from the recorded mail → tokens with `write`; code reuse → `invalid_grant`; profile-purpose challenge → `invalid_grant`.
- [ ] **Step 2:** Run — expected FAIL.
- [ ] **Step 3:** Implement. Keep `LoginGate` methods ≤ 30 lines (extract an `offeredSetupMethods()` helper).
- [ ] **Step 4:** Unit + integration (sw67 and sw66) + PHPStan — expected PASS.
- [ ] **Step 5:** Stop for review.

### Task 6: Challenge route for e-mail (send during login and forced setup)

**Files:**
- Modify: `src/Controller/ChallengeSetupController.php`, `src/Management/TwoFactorManager.php`, `src/Management/ManagementException.php`, `src/OAuth/TwoFactorErrorSubscriber.php` (if needed so the new codes render top-level in 6.6 and 6.7)
- Test: `tests/Integration/Controller/ChallengeSetupControllerTest.php`, `tests/Management/TwoFactorManagerTest.php`

**Interfaces:**
- Consumes: `EmailCodeService::send`, `Settings::isEmailOnlyAllowed`, `ChallengeService::attachPendingMethod`.
- Produces:
  - Route `POST /api/_action/mucki-admin-2fa/challenge/email` (`auth_required: false`), body `{challenge, client_id?}` → `200 {resend_in, email_hint}` when sent; `429 {errors:[{code: mucki_2fa_email_throttled, meta:{retry_after}}]}` (same error shape as the existing ManagementException responses); `503 mucki_2fa_email_failed`; unusable challenge → existing `challengeUnusable` error. Does not reserve a verification attempt.
  - Login purpose: only if the user has a usable e-mail method, else `invalidInput`.
  - Setup purpose: only if `email` is offerable (same rule as `LoginGate::setupChallenge`), else `invalidInput`; `TwoFactorManager::startChallengeEmailSetup(Challenge $c): string` creates (or reuses the challenge's pending e-mail method) an unconfirmed method `type=email`, `secret = encrypt(fingerprint(current email))`, attaches it as pending (replacing a pending TOTP method; the orphan is removed by the existing age cleanup), returns its id. User without email → `invalidInput`.
  - `TwoFactorManager::startChallengeSetup` (TOTP) reuses the pending method only if it is TOTP, otherwise creates a new TOTP one (switch back and forth works).

- [ ] **Step 1:** Integration tests: login challenge send → 200 and a recorded `TwoFactorCodeEmail`; immediate second call → 429 with `retry_after` 60±1; failing transport → 503 and no `log_entry` with the address (Review Focus 4); setup challenge with `allowEmailOnly=true` → pending e-mail method created, code confirms via `mucki_2fa` grant with `method=email` → tokens + recovery codes + enrolment mail; setup challenge with `allowEmailOnly=false` → 400 (Review Focus 5); consumed challenge → challengeUnusable. Unit `TwoFactorManagerTest`: TOTP ↔ e-mail pending switch.
- [ ] **Step 2:** Run — expected FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Integration sw67 + sw66, unit, PHPStan — expected PASS.
- [ ] **Step 5:** Stop for review.

### Task 7: Profile setup, operator gate, status

**Files:**
- Modify: `src/Management/TwoFactorManager.php`, `src/Controller/SelfServiceController.php`, `src/Controller/UserAdminController.php` (nothing new except status types), `src/Command/StatusCommand.php`
- Test: `tests/Management/TwoFactorManagerTest.php`, `tests/Integration/Controller/SelfServiceControllerTest.php`, `tests/Integration/Command/ResetCommandTest.php`

**Interfaces:**
- Consumes: `ChallengeService::issue(…, PURPOSE_PROFILE, EMAIL_CODE_TTL_SECONDS)`, `ChallengeStorage::findOpenByPendingMethod`, `EmailCodeService`, `UsableMethods`.
- Produces:
  - Operator gate `TwoFactorManager::assertCanEnrol(string $userId, MethodType $type): void` → `ManagementException::methodNotAllowed()` (403, code `mucki_2fa_method_not_allowed`) if the type is not in `enabledMethods`, or if type is e-mail, `allowEmailOnly` is false and the user has no other usable method. Called in `startTotpSetup` (profile path; the forced-setup path already filters), `startEmailSetup`, `startChallengeEmailSetup`.
  - `TwoFactorManager::startEmailSetup(string $userId): array{methodId: string, emailHint: string, resendIn: int}` — removes an existing unusable e-mail method of the user (re-confirm after address change), refuses if a usable one exists (`invalidInput`), creates the pending method, issues a `profile` challenge (client `administration`, scopes `[]`, TTL 600) with the method attached, sends the code. Throttled → `ManagementException::emailThrottled(int $retryAfter)`; failed → `emailFailed()`.
  - `TwoFactorManager::resendEmailSetup(string $userId, string $methodId): array{resendIn: int}` via `findOpenByPendingMethod`.
  - `TwoFactorManager::confirmEmailSetup(string $userId, string $methodId, string $code, EnrolmentContext $context): ?array` — same contract as `confirmTotpSetup` (recovery codes on first method, notifier, conditional confirm); verifies via `EmailCodeService::verify` on the profile challenge after `reserveAttempt`; wrong code → null; consumes the challenge on success.
  - Routes (all `user-verified`): `POST /api/_action/mucki-admin-2fa/me/email`, `POST …/me/email/{methodId}/resend`, `POST …/me/email/{methodId}/confirm` `{code}`.
  - `status()` lists confirmed methods with added `usable` (bool) and, for e-mail methods, `emailHint`; `configured` counts usable methods only. `usersStatus`/badge/CLI `status` show the type; `reset` deletes e-mail methods as all others (already, assert).

- [ ] **Step 1:** Tests: profile setup end-to-end (start → code from recorded mail → confirm → recovery codes on first method, enrolment mail sent, audit via `profile`); wrong code 5 times → challenge exhausted; start with `enabledMethods=["totp"]` → 403; start without other method and `allowEmailOnly=false` → 403, with TOTP present → OK; TOTP start with `enabledMethods=["email"]` → 403; re-confirm after address change replaces the unusable method; `status` shows `usable:false` and `configured:false` when the only method is unusable; removing the second-to-last method so that only e-mail remains is allowed with `allowEmailOnly=false`; `mucki-admin-2fa:status` CLI prints `email`.
- [ ] **Step 2:** Run — expected FAIL.
- [ ] **Step 3:** Implement (split `TwoFactorManager` if it passes ~450 lines: move the e-mail setup into `src/Management/EmailEnrolment.php` and delegate).
- [ ] **Step 4:** Unit, integration (sw67 + sw66), PHPStan — expected PASS.
- [ ] **Step 5:** Stop for review.

### Task 8: Address change notice

**Files:**
- Create: `src/Email/EmailChangeSubscriber.php`, `src/Email/EmailChangeNotifier.php`
- Modify: `src/Resources/config/services.xml`
- Test: `tests/Email/EmailChangeNotifierTest.php`, `tests/Integration/Email/EmailChangeTest.php`

**Interfaces:**
- Consumes: `UsableMethods`, core `AbstractMailService` (async is fine here, like `EnrolmentNotifier`), template `mucki_admin_2fa.email_changed`, `EnrolmentMailSource` with type name.
- Produces:
  - `EmailChangeSubscriber` listens to `PreWriteValidationEvent` (collects, for `user` update commands whose payload contains `email`, the old address of users that have an e-mail method) and to `EntityWrittenContainerEvent` / `user.written` (after the write: if the normalised address really changed → `EmailChangeNotifier::notify(userId, oldEmail)`). Never throws, never blocks the write.
  - `EmailChangeNotifier::notify(string $userId, string $oldEmail): void` — logs `email_method_invalidated` (user id, reason `address_changed`), sends `email_changed` to the OLD address (locale of the user), errors swallowed and logged with user id only. The method row itself is not changed (invalidity is derived by `UsableMethods`).

- [ ] **Step 1:** Tests: unit notifier (mail to old address, no new address in template data, log without addresses, mail failure swallowed); integration: updating `user.email` via the DAL repository for a user with an e-mail method → one mail to the old address and the method is unusable at the next login (401 offers no `email`); same update for a user without e-mail method → no mail; case-only change (`A@b.de` → `a@b.de`) → no mail, method stays usable.
- [ ] **Step 2:** Run — expected FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Unit, integration (sw67 + sw66), PHPStan — expected PASS.
- [ ] **Step 5:** Stop for review.

### Task 9: Admin UI (login step, profile, user management)

**Files:**
- Create: `src/Resources/app/administration/src/component/mucki-2fa-email-setup/` (`index.js`, `.html.twig`, `.scss`)
- Modify: `component/mucki-2fa-login-step/*`, `view/mucki-2fa-profile/*`, `component/mucki-2fa-user-card/*`, `extension/sw-users-permissions-user-listing/*` (type label only if shown), `service/mucki-admin-2fa.api.service.js`, `helper/two-factor-response.js`, `helper/profile-status.js`, `snippet/de-DE.json`, `snippet/en-GB.json`
- Test: manual test list in the task report (no JS test setup, see CLAUDE.md)

**Interfaces:**
- Consumes: 401 payload fields (Task 5), `/challenge/email` (Task 6), `/me/email*` and `status().methods[].usable/emailHint` (Task 7).
- Produces: API service methods `sendChallengeEmail(challenge)`, `startEmail(verifiedToken)`, `resendEmail(methodId, verifiedToken)`, `confirmEmail(methodId, code, verifiedToken)`.
  - Login step: method choice lists „Code per E-Mail an {hint}“; selecting it shows „Code senden“ with a countdown (`email_resend_in`/`resend_in`/`retry_after`), auto-sent state when `email_sent`, error banners for `send_failed`/503 („Code konnte nicht gesendet werden. Nutze eine andere Methode oder einen Wiederherstellungscode.“) and throttled; forced setup offers e-mail when in `methods` and sends via `/challenge/email`; exchange uses `method: 'email'`.
  - Profile: „E-Mail-Code hinzufügen“ only if `email` is enabled and (`allowEmailOnly` or another usable method) — expose both flags in `status()` as `emailSetupAllowed` (bool, computed server-side with the Task 7 gate; add it there if Task 7 did not); unusable method shown „deaktiviert – Adresse geändert“ with „Neu bestätigen“.
  - User card / listing: method type label for `email`.
  - Stage-1 admin JS rules (CLAUDE.md) apply: no `:help-text` in `sw-modal`, `$t(key, {...})`, buttons in forms `type="button"`, code input attributes helper.

- [ ] **Step 1:** Implement; build Vite (sw67) then Webpack (sw66) per CLAUDE.md; `assets:install`, `cache:clear`.
- [ ] **Step 2:** Browser check in sw67 and sw66 (Playwright, temporary users with random passwords never written to files, deleted afterwards; plugin config restored afterwards; mails read from the DDEV Mailpit UI): e-mail-only login with auto send; TOTP+email login choosing e-mail; resend countdown; failing delivery (`disableDelivery` on) shows the banner; profile setup and re-confirm after address change; forced setup with `allowEmailOnly` on/off. Record results in the report.
- [ ] **Step 3:** Stop for review.

### Task 10: Docs, version, release readiness

**Files:**
- Modify: `composer.json` (version `0.2.0`), `CHANGELOG.md` (section `[0.2.0]`, incl. „bestehende Shops: E-Mail muss in den aktivierten Methoden eingeschaltet werden“), `README.md` (de/en: e-mail method, `allowEmailOnly` and its weakness, instant delivery, no BCC, failure log guard, address change behaviour), `CLAUDE.md` (stage-2 rulings and new services), `.github/workflows/ci.yml` only if new tests need it
- Test: full suites

- [ ] **Step 1:** Update docs and version; bump the sw67/sw66 lock and `plugin:update` in db and db_test (memory "Versionssprung static-plugin").
- [ ] **Step 2:** Run unit, integration (sw67 + sw66), PHPStan; expected all green.
- [ ] **Step 3:** Stop for review; the user commits, opens the PR and checks CI.
