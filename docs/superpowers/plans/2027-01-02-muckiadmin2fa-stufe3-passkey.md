# MuckiAdmin2FA Stufe 3 (Passkeys) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admins can log in with a passkey instead of password + second factor, use a passkey as second factor after the password, and confirm sensitive actions with a passkey; the password stays valid as fallback.

**Architecture:** A new `src/Passkey/` area wraps `lbuchs/webauthn` behind the `PasskeyVerifier` interface and adds our own checks (exact origin, user verification, signature counter, user binding, single-use signed tickets). Passkeys are method rows (`type = passkey`) plus a row in the new table `mucki_admin_2fa_passkey`. A new OAuth grant `mucki_passkey` (registered like `mucki_2fa`) issues tokens for the passwordless login and for `user-verified`; the existing `mucki_2fa` grant learns `method=passkey`. The admin UI gets a WebAuthn helper, the login button/autofill, the passkey step, profile management and a `sw-verify-user-modal` override.

**Tech Stack:** PHP 8.3–8.5, Shopware 6.6/6.7 (DBAL, League OAuth2 8/9), `lbuchs/webauthn ^2.2`, `ext-openssl`, admin JS (Webpack 6.6, Vite 6.7/master), PHPUnit 11, Playwright (virtual authenticator).

**Spec:** `docs/superpowers/specs/2027-01-02-muckiadmin2fa-stufe3-passkey-design.md` (builds on the base spec and the stage-2 spec in the same folder). Read the spec; `CLAUDE.md` holds the stage-1/2 rulings (usable ≠ configured, operator gate, pending rows, logging, admin JS pitfalls).

## Global Constraints

- Namespace `MuckiAdmin2FA\`; `declare(strict_types=1)`, `final`/`readonly` by default, max 30 lines per method, max 4 parameters (constructors excepted), early returns.
- Shopware 6.6 and 6.7, PHP 8.3–8.5; unit + integration must pass in sw67 and sw66 (plugin copy, rsync command in CLAUDE.md), PHPStan clean in sw67.
- Library `lbuchs/webauthn ^2.2` only (no `web-auth/*`); it is used exclusively inside `LbuchsPasskeyVerifier`. Before writing the adapter, read `vendor/lbuchs/webauthn/src/WebAuthn.php` of the installed version.
- Registration: `residentKey: required`, `userVerification: required`, `attestation: none`. Every assertion (login, second factor, confirm) requires UV=1 and UP=1.
- Origin must equal exactly `https://<host>[:<port if not 443>]` of the current admin request; rpId = `Request::getHost()`; only `Request::isSecure()` requests; no `APP_URL` fallback, no host setting.
- Signed tickets: HMAC-SHA256 with key `hash_hmac('sha256', 'mucki_admin_2fa.passkey_ticket', APP_SECRET, true)`, valid 300 s, single use (hash stored on success only), the login-options route writes nothing to the database.
- Signature counter: stored > 0 and new ≤ stored → reject (`counter`); 0/0 allowed.
- Max 10 passkeys per user; name required, 1–64 characters (`Defaults::METHOD_NAME_MAX_LENGTH`), trimmed.
- `passkey` not in `enabledMethods` → passwordless login, confirm-with-passkey and inactivity button are off (routes 403 `MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED`, grant `invalid_grant`), no new setups; existing passkeys stay usable as second factor.
- Passkey login ignores the second-factor lockout and does not reset its counters; reset deletes passkeys; exempt users may use passkeys; forced setup never offers passkey.
- Never log challenge, ticket, clientDataJSON, authenticatorData, signature, attestation or a plain credential id (at most the first 8 hex chars of its SHA-256). Log context always `Defaults::DEFAULT_LOGGER_CONFIG`.
- New config option `passkey` in `enabledMethods`; default `["totp","email","passkey"]`; stored values of existing shops unchanged.
- Version 0.3.0. The user commits; implementers and reviewers do not commit (controller takes snapshot commits on `refs/snapshots/…`, pause after each task).
- Tests only via `ddev exec` after `ddev mutagen sync`; PHPUnit providers `static`; new unit test files go into `phpunit.unit.xml`. Never run a plain `composer update`.

## Review Focus

1. Passkey registered on another host (staging key used on prod, or prod key while on a second domain) → not in `allowCredentials`, grant answers `invalid_grant` (`unknown_credential`), and for a user whose only method is that passkey the login still demands a second factor (configured, not offered) — tests in Task 4 (`UsableMethods`) and Task 6.
2. The same assertion/ticket sent twice (replay, double click) → first call tokens, second `invalid_grant` (`ticket`) — test in Task 6.
3. `sw-verify-user-modal` confirmed with another admin's passkey → no token, the bearer stays unchanged — test in Task 6 (server) and Task 9 (browser).
4. Ticket manipulated (purpose, rpId or user swapped, signature altered) or 301 s old → rejected before any credential lookup — test in Task 3.
5. Operator removes `passkey` from `enabledMethods` while a user has only passkeys → password + passkey as second factor still works, passwordless login and confirm are refused, profile shows no "add" — tests in Task 5, Task 6 and Task 9.

---

### Task 1: Dependency, schema, storage, constants

**Files:**
- Modify: `composer.json` (require `lbuchs/webauthn: ^2.2`, `ext-openssl: *`), `src/Core/MethodType.php`, `src/Core/Defaults.php`, `src/Persistence/ChallengeRecord.php`, `ChallengeStorage.php`, `ChallengeRepository.php`, `src/Challenge/Challenge.php`, `src/Challenge/ChallengeService.php`, `src/MuckiAdmin2FA.php` (uninstall drops new tables), `src/Resources/config/services.xml`, tests that use `MethodType::Webauthn`, `tests/Support/InMemoryChallengeStorage.php`
- Create: `src/Migration/Migration1798974000Passkey.php`, `src/Persistence/PasskeyRecord.php`, `PasskeyStorage.php`, `PasskeyRepository.php`, `UsedTicketStorage.php`, `UsedTicketRepository.php`, `tests/Support/InMemoryPasskeyStorage.php`, `tests/Support/InMemoryUsedTicketStorage.php`
- Test: `tests/Integration/Persistence/RepositoriesTest.php`, `tests/Integration/UninstallTest.php`, `tests/Challenge/ChallengeServiceTest.php`

**Interfaces:**
- Produces:
  - `MethodType::Webauthn = 'webauthn'` is replaced by `MethodType::Passkey = 'passkey'` (never stored before: it was not implemented). Tests that used `Webauthn` as "not implemented" switch to a raw unknown string (e.g. `'sms'`) where the production code takes strings, otherwise to the new case with adjusted expectations.
  - Defaults: `PASSKEY_GRANT_TYPE = 'mucki_passkey'`, `PASSKEY_TICKET_TTL_SECONDS = 300`, `PASSKEY_TIMEOUT_SECONDS = 120`, `PASSKEY_MAX_PER_USER = 10`, `PASSKEY_PENDING_TTL_SECONDS = 300`, `TICKET_PURPOSE_LOGIN = 'passkey_login'`, `TICKET_PURPOSE_VERIFY = 'passkey_verify'`, `RESPONSE_USER = 'mucki_2fa_user'`. (`IMPLEMENTED_METHODS` changes in Task 5.)
  - Table `mucki_admin_2fa_passkey`: `method_id BINARY(16)` PK FK→`mucki_admin_2fa_method.id` CASCADE, `user_id BINARY(16)` FK→`user.id` CASCADE, `credential_id VARBINARY(255)`, `public_key TEXT` (PEM), `rp_id VARCHAR(255)`, `sign_count BIGINT UNSIGNED NOT NULL DEFAULT 0`, `aaguid CHAR(32) NULL`, `transports JSON NULL`, `created_at`, `updated_at NULL`; UNIQUE (`credential_id`, `rp_id`), KEY `user_id`.
  - Table `mucki_admin_2fa_passkey_ticket`: `ticket_hash CHAR(64)` PK, `expires_at DATETIME(3)`, KEY `expires_at`.
  - Column `mucki_admin_2fa_challenge.webauthn_challenge VARBINARY(64) NULL` (idempotent via `information_schema`, pattern of `Migration1798801200EnrolmentAudit`).
  - `PasskeyRecord` (readonly): `string $methodId, string $userId, string $credentialId` (binary), `string $publicKey, string $rpId, int $signCount, ?string $aaguid, array $transports` (list<string>), `\DateTimeImmutable $createdAt, ?\DateTimeImmutable $updatedAt = null`.
  - `PasskeyStorage`: `insert(PasskeyRecord $p): void`; `findByCredential(string $credentialId, string $rpId): ?PasskeyRecord`; `listForUser(string $userId): list<PasskeyRecord>`; `find(string $methodId): ?PasskeyRecord`; `updateUsage(string $methodId, int $previousCount, int $newCount, \DateTimeImmutable $at): bool` (conditional on `sign_count = previousCount`).
  - `UsedTicketStorage::consume(string $ticketHash, \DateTimeImmutable $expiresAt, \DateTimeImmutable $now): bool` — deletes rows with `expires_at < now`, then inserts; a duplicate key returns false.
  - `ChallengeRecord`/`Challenge` gain `?string $webauthnChallenge = null` (appended); `ChallengeStorage::setWebauthnChallenge(string $id, string $challenge): void`.

- [ ] **Step 1:** Add `lbuchs/webauthn` + `ext-openssl` to `composer.json`; install in both shops: `ddev composer update muckiware/admin-2fa-plugin --with-dependencies --no-scripts` in sw67; rsync to sw66, `ddev mutagen sync`, same command in sw66. Check: only the plugin entry and the new `lbuchs/webauthn` entry changed in each `composer.lock`.
- [ ] **Step 2:** Extend `RepositoriesTest`: `testPasskeyInsertFindAndListForUser`, `testPasskeyCredentialUniquePerRpId` (same credential id on two rp ids allowed, same pair → exception), `testPasskeyUpdateUsageIsConditional` (previousCount mismatch → false, row unchanged), `testPasskeyRowsVanishWithMethodAndUser` (CASCADE), `testUsedTicketConsumeOnceAndPurgesExpired`, `testSetWebauthnChallenge`. `UninstallTest`: new tables dropped, migration runs twice without error.
- [ ] **Step 3:** Run `ddev mutagen sync && ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA --filter 'RepositoriesTest|UninstallTest'"` — expected FAIL (unknown tables/methods).
- [ ] **Step 4:** Implement migration, records, repositories, fakes, constants, enum rename, uninstall cleanup, `Challenge::$webauthnChallenge` mapping in `ChallengeService::resolve`.
- [ ] **Step 5:** Run unit suite, integration suite and PHPStan in sw67, then rsync + integration in sw66 — expected PASS.
- [ ] **Step 6:** Stop for the user's review (no commit).

### Task 2: WebAuthn core (adapter, relying party, assertion, authenticator)

**Files:**
- Create: `src/Passkey/RelyingParty.php`, `RelyingPartyResolver.php`, `PasskeyAssertion.php`, `PasskeyRegistration.php`, `PasskeyException.php`, `PasskeyVerifier.php`, `LbuchsPasskeyVerifier.php`, `PasskeyAuthenticator.php`, `tests/Support/SoftwareAuthenticator.php`, `tests/Support/Cbor.php`, `tests/Support/FakePasskeyVerifier.php`
- Modify: `src/Audit/AuditEvent.php`, `src/Resources/config/services.xml`, `phpunit.unit.xml`
- Test: `tests/Passkey/RelyingPartyTest.php`, `tests/Passkey/PasskeyAssertionTest.php`, `tests/Passkey/PasskeyAuthenticatorTest.php`, `tests/Integration/Passkey/LbuchsPasskeyVerifierTest.php`

**Interfaces:**
- Consumes: Task 1 `PasskeyStorage`, `PasskeyRecord`.
- Produces:
  - `RelyingParty` (readonly): `string $id, string $origin`; `static fromRequest(Request $r): ?self` (null unless `isSecure()`; origin adds `:port` when port ≠ 443).
  - `RelyingPartyResolver::current(): ?RelyingParty` (main request of `RequestStack`; null without request or without HTTPS).
  - `PasskeyAssertion` (readonly): `string $credentialId, string $clientDataJson, string $authenticatorData, string $signature, ?string $userHandle` (all binary); `static fromParameters(array $p): self` reads base64url keys `credential_id`, `client_data_json`, `authenticator_data`, `signature`, `user_handle` (optional), throws `PasskeyException::malformed()` on missing/invalid values or credential id > 255 bytes.
  - `PasskeyRegistration` (readonly): `string $credentialId, string $publicKey, int $signCount, ?string $aaguid`.
  - `PasskeyException extends \RuntimeException` with `public readonly string $reason` ∈ `malformed|ticket|unknown_credential|user_mismatch|signature|user_verification|origin|counter|not_allowed|unavailable`; named constructors per reason.
  - `PasskeyVerifier` (interface):
    - `creationOptions(RelyingParty $rp, string $userHandle, string $userName, string $displayName, array $excludeCredentialIds, string $challenge): array` — `publicKey` JSON for `navigator.credentials.create` (binary fields base64url).
    - `requestOptions(RelyingParty $rp, array $allowCredentialIds, string $challenge): array` — `publicKey` JSON for `navigator.credentials.get`.
    - `verifyRegistration(RelyingParty $rp, string $clientDataJson, string $attestationObject, string $challenge): PasskeyRegistration`
    - `verifyAssertion(RelyingParty $rp, PasskeyAssertion $a, string $publicKey, string $challenge): int` — returns the new signature counter.
  - `LbuchsPasskeyVerifier implements PasskeyVerifier`: before delegating, decodes clientDataJSON and requires `origin === $rp->origin` exactly (`origin`) and `type` `webauthn.create`/`webauthn.get`; delegates with UV and UP required; maps library exceptions to `signature` (or `user_verification` when the UV flag is missing). Challenge handling: our own random 32 bytes are passed in (the library's own challenge is not used).
  - User handle = the 16-byte binary user id.
  - `PasskeyAuthenticator::authenticate(PasskeyAssertion $a, string $challenge, RelyingParty $rp, ?string $expectedUserId): PasskeyRecord` — `findByCredential(credentialId, rp->id)` else `unknown_credential`; `userHandle` present and ≠ binary user id → `user_mismatch`; `$expectedUserId` set and ≠ record user → `user_mismatch`; verify; counter rule (stored > 0 and new ≤ stored → audit `passkey_counter_mismatch` + `counter`); `updateUsage` false → `counter`; also `MethodStorage::markUsed`-equivalent `last_used_at` on the method row. Returns the updated record.
  - `AuditEvent` cases: `PasskeyLogin = 'passkey_login'`, `PasskeyLoginFailed = 'passkey_login_failed'`, `PasskeyCounterMismatch = 'passkey_counter_mismatch'`, `PasskeyVerified = 'passkey_verified'`.
  - Test helper `SoftwareAuthenticator`: `__construct(string $rpId, string $origin)`, `register(string $challenge, string $userHandle): array{credentialId, clientDataJson, attestationObject}` (ES256 key via `openssl_pkey_new`, attestation `none`, flags UP|UV|AT), `assert(string $challenge, string $credentialId, array $flags = ['up' => true, 'uv' => true], ?int $counter = null, ?string $origin = null): PasskeyAssertion`. `Cbor` encodes only maps, byte/text strings, ints.

- [ ] **Step 1:** Unit tests: `RelyingPartyTest` (`testHttpRequestGivesNull`, `testOriginAddsNonDefaultPort` 8443 → `https://admin.test:8443`, `testDefaultPortOmitted`); `PasskeyAssertionTest` (valid base64url round trip, missing `signature` → `malformed`, 256-byte credential id → `malformed`); `PasskeyAuthenticatorTest` with `FakePasskeyVerifier` + in-memory storage: `testUnknownCredentialOnOtherRpId`, `testUserHandleMismatch`, `testExpectedUserMismatch`, `testCounterRegressionRejectedAndAudited` (stored 7, new 7 → `counter`), `testZeroCountersAllowed`, `testSuccessUpdatesCounterAndLastUsed`.
- [ ] **Step 2:** Integration `LbuchsPasskeyVerifierTest` with `SoftwareAuthenticator`: `testRegistrationAndAssertionRoundTrip`, `testAssertionWithoutUserVerificationRejected` (`user_verification`), `testWrongOriginRejected` (`https://evil.test` and subdomain `https://x.admin.test` → `origin`), `testWrongChallengeRejected` (`signature`), `testWrongRpIdRejected`, `testOptionsShape` (creation options: `authenticatorSelection.residentKey = required`, `userVerification = required`, `attestation = none`, `excludeCredentials` ids base64url; request options: `userVerification = required`, `allowCredentials` as given, `timeout` 120000).
- [ ] **Step 3:** Run unit + `--filter LbuchsPasskeyVerifierTest` — expected FAIL.
- [ ] **Step 4:** Implement the classes; wire services (`RelyingPartyResolver` gets `request_stack`; `PasskeyVerifier` alias → `LbuchsPasskeyVerifier`, rp name = `Settings::getShopName()`).
- [ ] **Step 5:** Run unit, integration, PHPStan (sw67) and integration in sw66 — expected PASS.
- [ ] **Step 6:** Stop for the user's review (no commit).

### Task 3: Signed tickets

**Files:**
- Create: `src/Passkey/TicketSigner.php`, `src/Passkey/IssuedTicket.php`, `src/Passkey/OpenTicket.php`
- Modify: `src/Resources/config/services.xml`, `phpunit.unit.xml`
- Test: `tests/Passkey/TicketSignerTest.php`

**Interfaces:**
- Consumes: Task 1 `UsedTicketStorage`, Task 2 `RelyingParty`, `PasskeyException`.
- Produces:
  - `IssuedTicket` (readonly): `string $ticket` (opaque base64url string), `string $challenge` (32 random bytes).
  - `OpenTicket` (readonly): `string $challenge, string $purpose, ?string $userId, string $hash, \DateTimeImmutable $expiresAt`.
  - `TicketSigner::__construct(string $appSecret, UsedTicketStorage $used, Clock $clock)`; `issue(string $purpose, RelyingParty $rp, ?string $userId): IssuedTicket` — payload = version, purpose, rp id, user id (hex or empty), challenge, expiry (now + 300 s), HMAC over it; `open(string $ticket, string $purpose, RelyingParty $rp, ?string $userId): OpenTicket` — any mismatch/expiry/bad MAC → `PasskeyException::ticket()` (MAC compared with `hash_equals` before anything else is trusted); `consume(OpenTicket $t): void` — `UsedTicketStorage::consume` false → `ticket`.

- [ ] **Step 1:** Tests: `testIssueOpenConsumeRoundTrip`, `testConsumeTwiceFails`, `testExpiredAfter300Seconds` (299 s ok, 301 s → `ticket`), `testPurposeMismatch`, `testRpMismatch`, `testUserMismatch` (verify ticket for user A opened as user B; login ticket opened with a user id), `testTamperedPayloadOrMac` (flip one byte each), `testGarbageInput` ('', 'a.b', 10 kB string).
- [ ] **Step 2:** Run unit `--filter TicketSignerTest` — expected FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run unit + PHPStan — expected PASS.
- [ ] **Step 5:** Stop for the user's review (no commit).

### Task 4: Registration and management in the profile

**Files:**
- Create: `src/Management/PasskeyEnrolment.php`
- Modify: `src/Email/MethodUsability.php` (new case), `src/Email/UsableMethods.php`, `src/Management/EnrolmentGate.php`, `src/Management/StatusReport.php`, `src/Management/TwoFactorManager.php` (reset unchanged behaviour via CASCADE, removeMethod), `src/Management/ManagementException.php`, `src/Controller/SelfServiceController.php`, `src/Command/StatusCommand.php`, `src/Resources/config/config.xml` (option `passkey`, default), `src/Resources/config/services.xml`
- Test: `tests/Email/UsableMethodsTest.php`, `tests/Management/PasskeyEnrolmentTest.php`, `tests/Management/EnrolmentGateTest.php`, `tests/Integration/Controller/SelfServicePasskeyTest.php`, `tests/Integration/Command/StatusCommandTest.php`

**Interfaces:**
- Consumes: Tasks 1–2 (`PasskeyStorage`, `PasskeyVerifier`, `RelyingPartyResolver`, `SoftwareAuthenticator`), `MethodConfirmation::confirm`, `EnrolmentGate::assertCanEnrol`, `PendingMethods::removeStale`.
- Produces:
  - `MethodUsability::OtherHost` (configured, not usable). `UsableMethods::usability()` for a passkey: no current rp or record missing or `rpId ≠ current rp id` → `OtherHost`, else `Usable`. `UsableMethods` gets `PasskeyStorage` and `RelyingPartyResolver` injected.
  - `PasskeyEnrolment::start(string $userId): array{id: string, publicKey: array}` — rp required (`unavailable` → `ManagementException::passkeyUnavailable()` 400 `MUCKI_ADMIN_2FA__PASSKEY_UNAVAILABLE`), gate, ≥ 10 confirmed passkeys → 400 `MUCKI_ADMIN_2FA__PASSKEY_LIMIT`; removes older pending passkey rows of the user; inserts a pending method row (`type passkey`, `secret` = base64url challenge); options with `excludeCredentials` = user's passkeys for this rp.
  - `PasskeyEnrolment::confirm(string $userId, string $methodId, array $input, EnrolmentContext $context): array` — `$input` keys `name`, `client_data_json`, `attestation_object`, `transports`; pending row must exist and be ≤ 300 s old (else 400 `MUCKI_ADMIN_2FA__INVALID_INPUT`); gate re-checked; name 1–64 after trim; `verifyRegistration` failure → 400 `MUCKI_ADMIN_2FA__PASSKEY_INVALID`; inserts `PasskeyRecord`, sets `secret` to `''`, then `MethodConfirmation::confirm` (recovery codes for the first usable method, audit, enrolment mail). Returns `['recoveryCodes' => list<string>]`.
  - `PasskeyEnrolment::rename(string $userId, string $methodId, string $name): void` (user-verified).
  - Routes (all `auth_required` and user-verified via `requireUserVerified`, like the TOTP/e-mail profile routes): `POST me/passkey` → `start`; `POST me/passkey/{methodId}/confirm` → `confirm`; `PATCH me/passkey/{methodId}` → `rename`. Plan deviation from spec §6: the pending registration challenge lives in the pending method row's `secret` (base64url), not in the challenge table — record it in spec §11 (Task 9).
  - `StatusReport::status()` per passkey method adds `rpId`, `lastUsedAt`, `usable`; `passkeySetupAllowed` (gate ∧ rp available ∧ < 10); `users/status.types` includes `passkey` when usable; `userCard` data lists passkeys with name, rpId, createdAt, lastUsedAt.
  - `StatusCommand` shows `passkey (N)`.

- [ ] **Step 1:** Unit: `UsableMethodsTest::testPasskeyOnOtherHostIsConfiguredNotUsable`, `testPasskeyWithoutRequestIsOtherHost`; `PasskeyEnrolmentTest` (limit 10 → `PASSKEY_LIMIT`, pending older than 300 s → `INVALID_INPUT`, name '' and 65 chars → `INVALID_INPUT`, gate off → `METHOD_NOT_ALLOWED`, first usable method → recovery codes, second → none, start twice → one pending row). `EnrolmentGateTest` for `Passkey`.
- [ ] **Step 2:** Integration `SelfServicePasskeyTest` (HTTPS request, `SoftwareAuthenticator`): start → confirm → `me` lists passkey with `usable: true`, `rpId`; without user-verified 403; plain HTTP → `PASSKEY_UNAVAILABLE`; rename; delete via `methods/{id}` removes the passkey row; reset removes passkeys. `StatusCommandTest` shows `passkey (1)`.
- [ ] **Step 3:** Run both — expected FAIL.
- [ ] **Step 4:** Implement.
- [ ] **Step 5:** Run unit, integration, PHPStan (sw67), integration sw66 — expected PASS.
- [ ] **Step 6:** Stop for the user's review (no commit).

### Task 5: Passkey as second factor

**Files:**
- Modify: `src/Core/Defaults.php` (`IMPLEMENTED_METHODS = ['totp', 'email', 'passkey']`), `src/Policy/SetupMethodOffer.php` (never passkey), `src/OAuth/LoginGate.php`, `src/OAuth/LoginDecision.php`, `src/OAuth/TwoFactorRequiredException.php`, `src/OAuth/TwoFactorGrant.php`, `src/Factor/FactorVerifier.php`, `src/Resources/config/services.xml`
- Test: `tests/OAuth/LoginGateTest.php`, `tests/Policy/SetupMethodOfferTest.php`, `tests/Factor/FactorVerifierTest.php`, `tests/Integration/OAuth/PasskeySecondFactorTest.php`

**Interfaces:**
- Consumes: Task 2 `PasskeyAuthenticator`, `PasskeyVerifier::requestOptions`, `PasskeyAssertion::fromParameters`; Task 1 `setWebauthnChallenge`.
- Produces:
  - `LoginDecision` gains `?array $passkeyOptions = null` (appended) + `withPasskeyOptions(array $o): self`; 401 payload key `passkey_options` only when set (`{publicKey: …}`).
  - `LoginGate`: when `passkey` is among the offered (usable) types of a login challenge, generate 32 random bytes, `setWebauthnChallenge`, attach request options with `allowCredentials` = user's passkeys for the current rp.
  - `TwoFactorGrant`: `method=passkey` reads the assertion parameters instead of `code`; `FactorVerifier::verifyPasskey(Challenge $c, PasskeyAssertion $a): FactorResult` — reserves an attempt first (same limit/lockout as other methods), needs `webauthnChallenge`, calls `PasskeyAuthenticator::authenticate(…, expectedUserId: $c->userId)`; any `PasskeyException` counts as a failed attempt.

- [ ] **Step 1:** Unit: `LoginGateTest::testPasskeyOfferedWithOptions` (allowCredentials = ids of this rp only), `testPasskeyOnlyOtherHostNotOffered` (methods without passkey, challenge still issued), `testNoPasskeyOptionsWithoutPasskey`; `SetupMethodOfferTest::testNeverOffersPasskey` (`enabledMethods=['passkey']` → `['totp']`); `FactorVerifierTest::testPasskeyFailureReservesAttempt`, `testPasskeyOfOtherUserRejected`.
- [ ] **Step 2:** Integration `PasskeySecondFactorTest`: password → 401 with `methods` containing `passkey` and `passkey_options` → `mucki_2fa` with `method=passkey` + assertion → tokens; replayed assertion → `invalid_grant`; UV=0 → `invalid_grant`, attempt counted; `enabledMethods` without `passkey` → still offered and works (Review Focus 5).
- [ ] **Step 3:** Run — expected FAIL.
- [ ] **Step 4:** Implement.
- [ ] **Step 5:** Run unit, integration, PHPStan (sw67), integration sw66 — expected PASS.
- [ ] **Step 6:** Stop for the user's review (no commit).

### Task 6: Passwordless grant, confirm with passkey, options routes

**Files:**
- Create: `src/OAuth/PasskeyGrant.php`, `src/Passkey/PasskeyLogin.php`, `src/Controller/PasskeyController.php`
- Modify: `src/OAuth/GrantRegistrar.php` (third factory), `src/OAuth/TokenResponseExtras.php` (`setUser(string $username)`), `src/OAuth/TokenResponseSubscriber.php`, `src/OAuth/TwoFactorErrorSubscriber.php` (if needed for 6.6 rendering), `src/Resources/config/services.xml` (routes are picked up by the `*Controller.php` attribute import)
- Test: `tests/Passkey/PasskeyLoginTest.php`, `tests/Integration/OAuth/PasskeyGrantTest.php`, `tests/Integration/OAuth/CoreWiringDriftTest.php` (grant list)

**Interfaces:**
- Consumes: Tasks 2–3, `BearerUserResolver::resolve()`, `ExternalTokenRemover::remove()`, `Settings::getEnabledMethods()`, `UserDirectory`.
- Produces:
  - `PasskeyLogin::loginOptions(): array{publicKey: array, ticket: string}` — gate (`passkey` enabled → else `ManagementException::methodNotAllowed()`), rp (else `passkeyUnavailable()`), ticket purpose `passkey_login`, `allowCredentials: []`.
  - `PasskeyLogin::verifyOptions(string $userId): array{publicKey: array, ticket: string}` — gate, rp, ticket purpose `passkey_verify` bound to the user, `allowCredentials` = user's passkeys for this rp.
  - `PasskeyLogin::authenticate(string $ticket, PasskeyAssertion $a, bool $verify, ?string $bearerUserId): string` (returns user id) — gate; `verify` requires `$bearerUserId` and opens the ticket with it; `authenticate(…, expectedUserId: $verify ? $bearerUserId : null)`; consume ticket after a valid assertion; audit `passkey_login` / `passkey_verified`, failures `passkey_login_failed` with `reason`.
  - `PasskeyGrant` (`getIdentifier()` = `mucki_passkey`): client `administration` validated like `TwoFactorGrant::validateClient`; parameters `ticket` + assertion fields; scope `user-verified` requested → verify mode with bearer; scopes finalised **as `password`**; 6.7 `ExternalTokenRemover::remove`; `TokenResponseExtras::setUser(username)` → response key `mucki_2fa_user`; every `PasskeyException`/gate failure → `OAuthServerException::invalidGrant()` without reason; lockout is neither checked nor changed.
  - Routes in `PasskeyController`: `POST /api/_action/mucki-admin-2fa/passkey/login-options` (`auth_required: false`) and `POST /api/_action/mucki-admin-2fa/me/passkey/verify-options` (`auth_required: true`).

- [ ] **Step 1:** Unit `PasskeyLoginTest`: gate off → `METHOD_NOT_ALLOWED` for both options and `authenticate`; no rp → `PASSKEY_UNAVAILABLE`; verify without bearer → `ticket`; ticket consumed only after a valid assertion (failed assertion leaves the ticket usable until expiry).
- [ ] **Step 2:** Integration `PasskeyGrantTest` (HTTPS): login-options → assertion → `mucki_passkey` → 200 with access/refresh token, `mucki_2fa_user`, token carries `write` (and `admin` for admins); user with second-factor lockout still logs in and lock counters unchanged; replay → `invalid_grant` (Review Focus 2); login-options creates no DB row (count tables before/after); verify: own passkey + bearer → token with `user-verified`; other admin's passkey → `invalid_grant` (Review Focus 3); verify without bearer → `invalid_grant`; passkey of another rp → `invalid_grant`; gate off → options 403, grant `invalid_grant` (Review Focus 5). Drift test: grant `mucki_passkey` registered next to `password` and `mucki_2fa`.
- [ ] **Step 3:** Run — expected FAIL.
- [ ] **Step 4:** Implement.
- [ ] **Step 5:** Run unit, integration, PHPStan (sw67), integration sw66 — expected PASS.
- [ ] **Step 6:** Stop for the user's review (no commit).

### Task 7: Admin UI – login page, passkey step, inactivity dialog

**Files:**
- Create: `src/Resources/app/administration/src/helper/webauthn.js`
- Modify: `extension/sw-login-login/index.js` + `.html.twig`, `component/mucki-2fa-login-step/*`, `extension/sw-inactivity-login/index.js` (+ template block for the button), `helper/two-factor-response.js` (`passkeyOptions`), `service/mucki-admin-2fa.api.service.js`, `helper/code-input-attributes.js` (autocomplete `username webauthn`), `helper/method-type.js`, `snippet/de-DE.json`, `snippet/en-GB.json`

**Interfaces:**
- Consumes: routes and grant from Task 6, 401 `passkey_options` from Task 5.
- Produces:
  - `webauthn.js`: `isPasskeyCapable(): boolean` (`window.PublicKeyCredential` and `isSecureContext`), `isConditionalAvailable(): Promise<boolean>`, `toRequestOptions(json)`, `toCreationOptions(json)` (base64url → ArrayBuffer for `challenge`, `user.id`, credential ids), `assertionParameters(credential)` → `{credential_id, client_data_json, authenticator_data, signature, user_handle}` (base64url), `attestationParameters(credential)` → `{client_data_json, attestation_object, transports}`, `classifyWebAuthnError(error)` → `'cancelled'` (NotAllowedError/AbortError) | `'unsupported'` | `'failed'`.
  - API service: `passkeyLoginOptions()`, `passkeyVerifyOptions()`, `passkeyLogin({ticket, assertion, verify = false})` (posts `oauth/token` with `grant_type: mucki_passkey`, `client_id: administration`, `scope: verify ? 'user-verified' : 'write'`, bearer header only when `verify`), `exchange` accepts `method: 'passkey'` with assertion fields.
  - Login page: calls `passkeyLoginOptions()` on mount; 403/400/network error or `!isPasskeyCapable()` → no button; otherwise button "Mit Passkey anmelden" and, if conditional mediation is available, a conditional `get` with `AbortController` (aborted on button click or on password submit). Success → `muckiOnTwoFactorAuthenticated(tokens)`; a used-up ticket is replaced by fetching new options.
  - Login step: method `passkey` with button "Passkey verwenden" (user gesture), errors: cancelled → hint + retry; failed → generic error.
  - Inactivity dialog: button "Mit Passkey fortfahren" (only when the login options route answers 200); after tokens, `mucki_2fa_user === lastKnownUser` → continue like `handleLoginSuccess`, otherwise `window.location` to `#/sw/dashboard/index` and reload.

- [ ] **Step 1:** Build both shops (sw67 Vite, sw66 Webpack; commands in CLAUDE.md "Admin-Bundle-Strategie").
- [ ] **Step 2:** Browser in sw67 and sw66 with Playwright virtual authenticator (CDP `WebAuthn.enable`, `WebAuthn.addVirtualAuthenticator` with `protocol: ctap2`, `transport: internal`, `hasResidentKey: true`, `hasUserVerification: true`, `isUserVerified: true`), temporary admin with random password (never written to a file), passkey registered via API in the test setup: (1) button login → dashboard; (2) autofill login (field focus shows passkey) → dashboard; (3) password login → passkey step → dashboard; (4) `isUserVerified: false` → error, no login; (5) cancel (remove credential) → hint; (6) inactivity dialog with own passkey → same page continues; (7) `passkey` removed from `enabledMethods` → no button. Restore config, delete the user, remove Playwright artefacts of the run.
- [ ] **Step 3:** Stop for the user's review (no commit).

### Task 8: Admin UI – profile, confirm with passkey, user card

**Files:**
- Create: `component/mucki-2fa-passkey-setup/index.js` + `.html.twig` + `.scss`, `extension/sw-verify-user-modal/index.js` + `.html.twig`
- Modify: `view/mucki-2fa-profile/*`, `component/mucki-2fa-user-card/*`, `extension/sw-users-permissions-user-listing/*` (tooltip types), `helper/profile-status.js`, `service/mucki-admin-2fa.api.service.js` (`startPasskey`, `confirmPasskey`, `renamePasskey`), `main.js`, snippets

**Interfaces:**
- Consumes: Task 4 routes/status fields, Task 6 verify routes, Task 7 `webauthn.js`.
- Produces:
  - Profile "Passkeys": list (name, rpId, created, last used; hint "gilt für <rpId>" when `usable` false), "Passkey hinzufügen" only when `passkeySetupAllowed`, rename, delete (existing last-method rules and texts), recovery codes shown after the first method as today.
  - `sw-verify-user-modal` override (block around the password field; 6.6 and 6.7 templates): button "Mit Passkey bestätigen" when the logged-in user has a usable passkey and `passkey` is enabled (`verify-options` answers 200); flow: options → `get` → `passkeyLogin({verify: true})` → same success path as the core (`setBearerAuthentication` with the new access token, emit `verified` with the context) — the password path stays untouched.
  - User card: passkeys listed; listing tooltip shows "Passkey".

- [ ] **Step 1:** Build both shops.
- [ ] **Step 2:** Browser in sw67 and sw66 (virtual authenticator, temporary admins A and B): (1) A adds a passkey in the profile (name suggestion, recovery codes if first method), renames, deletes; (2) A edits a user → verify modal → "Mit Passkey bestätigen" → save works; (3) A's modal with only B's credential in the authenticator → error, bearer unchanged (Review Focus 3); (4) profile after switching to a second host name (or a passkey row with another rpId inserted via SQL) shows the host hint and no use; (5) `passkey` disabled → no add button, no modal button, passkey still listed. Restore config, delete users, clean artefacts.
- [ ] **Step 3:** Stop for the user's review (no commit).

### Task 9: Release pieces, docs, version

**Files:**
- Modify: `tests/Artifacts/release-vendor-smoke.php` (add `lbuchs\WebAuthn\WebAuthn` to the classes that must load from the ZIP vendor, and call `getGetArgs()` once to prove the library runs without Shopware), `tests/Artifacts/release-archive-test.sh` (require the class file), `composer.json` (version 0.3.0), `CHANGELOG.md` (`[0.3.0]`), `README.md`/`README.de.md` (passkeys, domain binding, HTTPS/`trusted_proxies` requirement, operator switch), `CLAUDE.md` (stage-3 rulings), spec §11 (deviations, if any), both shops' `composer.lock` (version bump) + `plugin:update` in `db` and `db_test`

- [ ] **Step 1:** Extend the smoke test and archive test; run `bash tests/Artifacts/release-archive-test.sh` against a locally built ZIP only if the release workflow's packaging script can run locally, otherwise rely on the PR run (note it in the report).
- [ ] **Step 2:** Docs and version; lock bump in both shops via `ddev composer update muckiware/admin-2fa-plugin --no-scripts` (check: only the package entry changed), `plugin:update` in `db` and `db_test` (memory "Versionssprung static-plugin"), `plugin:list` shows 0.3.0 in both shops.
- [ ] **Step 3:** Full unit + integration in sw67 and sw66, PHPStan sw67 — expected PASS.
- [ ] **Step 4:** Stop for the user's review (no commit).
