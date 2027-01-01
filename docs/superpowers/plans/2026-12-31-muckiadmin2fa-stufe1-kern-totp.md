# MuckiAdmin2FA Stufe 1 (Kern + TOTP) – Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **Arbeitsweise in diesem Repo:**
> - Claude committet nicht. Der User sichtet die Diffs und committet selbst.
> - Nach jedem Task: kurze Zusammenfassung schreiben und auf Freigabe warten.
> - Review-Pakete entstehen als losgelöste Snapshot-Commits (`git commit-tree` mit temporärem Index) unter `refs/snapshots/admin2fa/task-N`.
> - Branch: `feat/core-totp`. Das Repo ist leer, der Branch ist also zunächst unborn.

**Goal:** Admin-Login mit zweitem Faktor (TOTP + Wiederherstellungscodes). Die Prüfung läuft serverseitig im OAuth-Token-Endpunkt. Dazu kommen Richtlinie mit Übergangsfrist, „Gerät merken“, Service-Konten, Reset per UI/CLI und Logging nach MuckiLog-Konvention.

**Architecture:**
- Ein `kernel.request`-Subscriber (Prio 127) ersetzt im `shopware.api.authorization_server` den Grant `password` durch `TwoFactorPasswordGrant` und registriert den neuen Grant `mucki_2fa`.
- Die Entscheidung „Token oder Challenge“ trifft der Service `LoginGate`. Er ist frei von League-Abhängigkeiten und deshalb unit-testbar.
- Daten liegen in eigenen Tabellen und werden per DBAL angesprochen, ohne DAL-Entities: Die Admin-UI spricht nur Plugin-Routen an.
- Admin-Erweiterungen funktionieren in Shopware-Admin 6.6, 6.7 und `muckiware/master`.

**Tech Stack:** PHP 8.3–8.5, Shopware 6.6/6.7, `league/oauth2-server` 8.5/9.5, `spomky-labs/otphp` ^11.4 (nicht ^11.3: `withLabel()`/`withIssuer()` gibt es erst ab 11.4), `bacon/bacon-qr-code` ^3.0 (SVG, ohne GD), ext-sodium, PHPUnit 11, PHPStan Level 6, Vue 3 Admin.

**Spec:** `docs/superpowers/specs/2026-12-31-muckiadmin2fa-design.md`

## Global Constraints

**Composer und Plugin-Grundlagen**
- `composer.json`: Name `muckiware/admin-2fa-plugin`, Version `0.1.0`, Typ `shopware-platform-plugin`, Plugin-Klasse `MuckiAdmin2FA\MuckiAdmin2FA`, Namespace `MuckiAdmin2FA\` → `src/`, Tests `MuckiAdmin2FA\tests\` → `tests/`.
- `require`: `php: ~8.3.0 || ~8.4.0 || ~8.5.0`, `shopware/core: ~6.6.0 || ~6.7.0`, `spomky-labs/otphp: ^11.4`, `bacon/bacon-qr-code: ^3.0`, `ext-sodium: *`.
- `suggest`: `shopware/administration` und `muckiware/master`. Keines von beiden ist Pflicht.
- Nur der Grant `password` wird ersetzt. `client_credentials`, `refresh_token`, SSO (6.7; der Auth-Code-Grant läuft über das Approve) und fremde Grants (z. B. `heptacom_admin_open_auth_one_time_token`) bleiben unverändert.

**Konventionen**
- Code: `declare(strict_types=1)`, `final` + `readonly` wo möglich, ≤ 30 Zeilen pro Methode, ≤ 4 Parameter, Early Returns, PSR-12.
- Header-Docblock wie in den anderen Mucki-Plugins (`@package MuckiAdmin2FA`, `@copyright Copyright (c) 2026 by Muckiware`, `@license MIT`).
- Kompatibilität League 8/9: Überschriebene Methoden behalten die Parametertypen der League-8-Basis, also untypisiert, wo v8 untypisiert ist. Rückgabetypen dürfen ergänzt werden. Typisierte v9-Hilfsmethoden wie `getRequestParameter` werden nur aufgerufen, nie überschrieben.

**Tabellen, Rechte, Konfiguration**
- Tabellenpräfix `mucki_admin_2fa_`. Alle `user_id` sind Fremdschlüssel auf `user.id` mit `ON DELETE CASCADE`.
- ACL-Privilegien: `mucki_admin_2fa.reset`, `mucki_admin_2fa.exempt`.
- Config-Keys (`MuckiAdmin2FA.config.`):

  | Key | Default |
  |---|---|
  | `policy` (`off`\|`optional`\|`required`) | `optional` |
  | `gracePeriodDays` | 7 |
  | `rememberDeviceDays` (0 = aus) | 30 |
  | `enabledMethods` | `["totp"]` (Stufe 1) |

**Fachliche Werte**
- Challenge: 300 s gültig, höchstens 5 Fehlversuche, einmal verwendbar.
- TOTP: 30 s, 6 Stellen, ±1 Zeitfenster, kein erneutes Verwenden desselben Zeitschritts.
- Wiederherstellungscodes: 10 Stück, gehasht per `password_hash`, einmal verwendbar.
- Fehlerantwort: HTTP 401, OAuth-`error` = `mucki_2fa_required`.

**Logging**
- Jeder Log-Aufruf übergibt `Defaults::DEFAULT_LOGGER_CONFIG = ['muwa', 'admin2fa']` als Context, ohne assoziative Keys. Details stehen im Meldungstext.
- Level `info`, `warning` und `error`. `alert` und `notice` werden nicht verwendet.
- Nie geloggt werden Secrets, Codes, Device-, Challenge- und Recovery-Tokens oder Passwörter. Ein Fehler beim Loggen bricht nie einen Login ab.

**Admin-Oberfläche und Texte**
- Admin-Snippets `de-DE` und `en-GB`.
- Kein `:help-text` in `sw-modal`. `$t(key, {...})` statt `$tc(key, 0, {...})`.

**Tests**
- Ausführung nur per `ddev exec` im Projekt `sw67`, vorher `ddev mutagen sync`.
- Data Provider sind `static`.
- Neue Unit-Testdateien werden in `phpunit.unit.xml` eingetragen.

## Review Focus

1. **Token ohne zweiten Faktor über Nebenwege:**
   - `scope=user-verified` ohne Bearer.
   - Bearer eines anderen Users.
   - Abgelaufene oder bereits verbrauchte Challenge.
   - Challenge eines anderen Users bzw. Clients.

   Erwartung: jeweils kein Token. Pinnen in Task 7 und Task 8.
2. **Reset bei Pflicht mit abgelaufener Frist:** Erwartung: Der nächste Login verlangt sofort die Einrichtung, es gibt keinen Login nur mit Passwort. Pinnen in Task 5 (`RequirementEvaluatorTest::testResetAfterExpiredGraceRequiresSetup`) und Task 10.
3. **Methode wurde aus `enabledMethods` entfernt, der User hat sie aber eingerichtet:** Erwartung: Der Login mit dieser Methode funktioniert weiter. Pinnen in Task 5.
4. **`APP_SECRET` geändert, das Secret lässt sich nicht mehr entschlüsseln:** Erwartung: TOTP schlägt kontrolliert fehl und wird als `error` geloggt, Wiederherstellungscodes funktionieren weiter, es gibt keinen 500. Pinnen in Task 6 und Task 8.
5. **Logging wirft eine Exception** (MuckiLog-Fehler, DB weg): Erwartung: Der Login läuft trotzdem durch. Pinnen in Task 2.

---

## File Structure

```
composer.json, phpunit.xml, phpunit.unit.xml, phpstan.neon, bin/static-analyze-autoloader.php
README.md, CHANGELOG.md, CLAUDE.md, LICENSE (MIT)
src/MuckiAdmin2FA.php                         Plugin-Klasse, Uninstall räumt Tabellen ab
src/Core/Defaults.php                         Konstanten (Logger-Context, TTLs, Limits)
src/Core/Policy.php, MethodType.php           Enums
src/Service/Settings.php                      liest SystemConfig
src/Service/Clock.php                         dünner Wrapper (now(): DateTimeImmutable), testbar
src/Audit/AuditEvent.php, AuditLogger.php     Logging nach MuckiLog-Konvention
src/Persistence/*Repository.php               DBAL-Zugriff je Tabelle
src/Migration/Migration1798714800CreateTables.php
src/Crypto/SecretEncryptor.php                sodium secretbox
src/Totp/TotpService.php, QrCodeRenderer.php
src/Recovery/RecoveryCodeService.php
src/Device/TrustedDeviceService.php
src/Policy/RequirementEvaluator.php, Requirement.php
src/Challenge/ChallengeService.php, Challenge.php, IssuedChallenge.php, ChallengeException.php
src/Factor/FactorVerifier.php, LoginLockout.php
src/OAuth/LoginGate.php, LoginDecision.php    Entscheidung Token/Challenge
src/OAuth/TwoFactorPasswordGrant.php, TwoFactorGrant.php
src/OAuth/GrantRegistrar.php                  kernel.request Prio 127
src/OAuth/TwoFactorRequiredException.php      Factory für OAuthServerException
src/OAuth/BearerUserResolver.php, ExternalTokenRemover.php
src/OAuth/TokenResponseExtras.php, TokenResponseSubscriber.php
src/Management/TwoFactorManager.php           Reset, Exempt, Methoden entfernen (UI + CLI)
src/Controller/SelfServiceController.php, ChallengeSetupController.php, UserAdminController.php
src/Command/ResetCommand.php, StatusCommand.php
src/Resources/config/services.xml, routes.xml, config.xml
src/Resources/app/administration/src/...      Login-Schritt, Profil-Tab, Benutzerverwaltung
tests/...                                     spiegelt src/, Integration unter tests/Integration/
```

---

### Task 1: Plugin-Grundgerüst, Settings, Projekteinbindung

**Files:**
- Create:
  - die Root-Dateien aus der File Structure,
  - `src/MuckiAdmin2FA.php`, `src/Core/{Defaults,Policy,MethodType}.php`, `src/Service/{Settings,Clock}.php`,
  - `src/Resources/config/{services.xml,config.xml,routes.xml}`,
  - `tests/{TestBootstrap,UnitTestBootstrap}.php`.
- Test: `tests/Service/SettingsTest.php`, `tests/MuckiAdmin2FATest.php`
- Modify (Projekt): `composer.json` des Shop-Projekts (sw67) per `ddev composer require muckiware/admin-2fa-plugin:@dev`

Vorlagen für Bootstraps, `phpstan.neon` und den Autoloader sind die Dateien aus `MuckiFacilityPlugin` bzw. `MuckiFacilityMenuPlugin`. Plugin-Name und PSR-4-Zeile werden angepasst.

**Interfaces:**
- Produces:
  - `enum Policy: string { case Off = 'off'; case Optional = 'optional'; case Required = 'required'; }`
  - `enum MethodType: string { case Totp = 'totp'; case Email = 'email'; case Webauthn = 'webauthn'; }`
  - `Settings::getPolicy(): Policy` (bei unbekanntem Wert `Optional`), `getGracePeriodDays(): int` (≥ 0), `getRememberDeviceDays(): int` (≥ 0), `getEnabledMethods(): list<MethodType>`
  - `Clock::now(): \DateTimeImmutable` (UTC)
  - `Defaults`: `DEFAULT_LOGGER_CONFIG = ['muwa', 'admin2fa']`, `CHALLENGE_TTL_SECONDS = 300`, `CHALLENGE_MAX_ATTEMPTS = 5`, `RECOVERY_CODE_COUNT = 10`, `TOTP_PERIOD = 30`, `TOTP_DIGITS = 6`, `TOTP_WINDOW = 1`, `OAUTH_ERROR = 'mucki_2fa_required'`, `GRANT_TYPE = 'mucki_2fa'`, `TABLE_PREFIX = 'mucki_admin_2fa_'`, `PRIVILEGE_RESET = 'mucki_admin_2fa.reset'`, `PRIVILEGE_EXEMPT = 'mucki_admin_2fa.exempt'`

- [ ] **Step 1:** Branch anlegen: `cd custom/static-plugins/MuckiAdmin2FA && git switch -c feat/core-totp`
- [ ] **Step 2: Failing Tests schreiben**
  - `SettingsTest` mit `SystemConfigService`-Mock:
    - `testDefaultsWhenUnset` erwartet `Optional`, `7`, `30`, `[MethodType::Totp]`.
    - `testUnknownPolicyFallsBackToOptional`
    - `testNegativeDaysAreClampedToZero`
    - `testEnabledMethodsIgnoresUnknownValues`
  - `MuckiAdmin2FATest::testPluginIsActive` als Integrationstest: Das Plugin ist im Test-Kernel aktiv.
- [ ] **Step 3: Tests rot sehen:** `ddev mutagen sync && ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpunit -c phpunit.unit.xml"` → FAIL (Klassen fehlen)
- [ ] **Step 4: Implementieren**
  - Root-Dateien, Plugin-Klasse und Enums anlegen.
  - `config.xml` mit den vier Keys aus den Global Constraints, Labels de/en. `enabledMethods` als `multi-select` mit nur `totp` in Stufe 1.
  - `services.xml` mit Autowiring aus.
  - Danach `ddev composer require muckiware/admin-2fa-plugin:@dev` und `ddev exec bin/console plugin:refresh && ddev exec bin/console plugin:install -a MuckiAdmin2FA`.
- [ ] **Step 5: Tests grün:** Unit-Lauf wie oben, dazu Standardlauf `ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA"` → PASS. Außerdem `ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpstan analyse -c phpstan.neon"` → 0 Fehler.
- [ ] **Step 6:** Snapshot `refs/snapshots/admin2fa/task-1` anlegen, Zusammenfassung schreiben, auf Freigabe warten.

### Task 2: Audit-Logging nach MuckiLog-Konvention

**Files:**
- Create: `src/Audit/AuditEvent.php`, `src/Audit/AuditLogger.php`
- Test: `tests/Audit/AuditLoggerTest.php`

**Interfaces:**
- Consumes: `Defaults::DEFAULT_LOGGER_CONFIG`, `Psr\Log\LoggerInterface`
- Produces:
  - `enum AuditEvent: string`. Fälle mit Level:
    - `info`: `MethodAdded`, `MethodRemoved`, `FactorSucceeded`, `DeviceRemembered`, `DeviceRevoked`
    - `warning`: `FactorFailed`, `ChallengeExhausted`, `UserLockedOut`, `RecoveryCodeUsed`, `RecoveryCodesRegenerated`, `Reset`, `ExemptChanged`
    - `error`: `SecretUndecryptable`, `TechnicalError`
  - Methode `level(): string` liefert das Level des Falls.
  - `AuditLogger::log(AuditEvent $event, array<string, string> $fields = []): void`

- [ ] **Step 1: Failing Tests**
  - `testMessageFormatAndContext`: `log(AuditEvent::FactorFailed, ['user' => 'admin', 'method' => 'totp', 'ip' => '10.0.0.1'])` ruft `warning` genau einmal auf, mit Nachricht `[MuckiAdmin2FA] factor_failed user=admin method=totp ip=10.0.0.1` und Context `['muwa', 'admin2fa']`.
  - `testLevelsPerEvent` als static Data Provider über alle Fälle.
  - `testLoggerExceptionIsSwallowed`: Der Logger-Mock wirft `\RuntimeException`, `log()` wirft nicht (Review Focus 5).
  - `testValuesAreSanitised`: Werte mit Leerzeichen bzw. Zeilenumbrüchen werden zu `"…"` gequotet bzw. zu `\n` escaped.
- [ ] **Step 2: Tests rot sehen** (Unit-Lauf) → FAIL
- [ ] **Step 3: Implementieren**
  - Der Meldungstext ist `[MuckiAdmin2FA] <event-value>` plus ` key=value` in der übergebenen Reihenfolge. Event-Values sind snake_case.
  - `try/catch (\Throwable)` um den Logger-Aufruf, nichts weiterwerfen.
- [ ] **Step 4: Tests grün** (Unit-Lauf) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 3: Tabellen und DBAL-Repositories

**Files:**
- Create:
  - `src/Migration/Migration1798714800CreateTables.php`
  - `src/Persistence/{MethodRepository,RecoveryCodeRepository,TrustedDeviceRepository,ChallengeRepository,UserStateRepository}.php`
  - Value-Objects `src/Persistence/{MethodRecord,TrustedDeviceRecord,ChallengeRecord,UserState}.php`
- Modify: `src/MuckiAdmin2FA.php`. `uninstall()` droppt die fünf Tabellen, außer bei `keepUserData()`.
- Test: `tests/Integration/Persistence/RepositoriesTest.php`, `tests/Integration/UninstallTest.php`

**Schema** (alle IDs `BINARY(16)`, Zeitspalten `DATETIME(3)`, `created_at NOT NULL`, InnoDB, utf8mb4):

| Tabelle | Spalten |
|---|---|
| `mucki_admin_2fa_method` | `id` PK, `user_id`, `type` VARCHAR(32), `name` VARCHAR(255) NULL, `secret` LONGTEXT (verschlüsselt), `confirmed_at` NULL, `last_used_step` BIGINT NULL, `last_used_at` NULL, `created_at`. Index (`user_id`, `type`). |
| `mucki_admin_2fa_recovery_code` | `id` PK, `user_id`, `hash` VARCHAR(255), `used_at` NULL, `created_at` |
| `mucki_admin_2fa_trusted_device` | `id` PK, `user_id`, `token_hash` CHAR(64) UNIQUE, `user_agent` VARCHAR(255) NULL, `expires_at`, `last_used_at` NULL, `created_at` |
| `mucki_admin_2fa_challenge` | `id` PK, `token_hash` CHAR(64) UNIQUE, `user_id`, `client_id` VARCHAR(64), `scopes` JSON, `purpose` VARCHAR(16) (`login`\|`setup`), `pending_method_id` BINARY(16) NULL, `attempts` INT DEFAULT 0, `expires_at`, `consumed_at` NULL, `created_at` |
| `mucki_admin_2fa_user_state` | `user_id` PK, `grace_started_at` NULL, `preferred_method` VARCHAR(32) NULL, `exempt` TINYINT(1) DEFAULT 0, `exempt_by` BINARY(16) NULL, `exempt_at` NULL, `failed_attempts` INT DEFAULT 0, `failed_window_started_at` NULL, `locked_until` NULL, `created_at`, `updated_at` NULL |

**Interfaces:**
- Produces:
  - `MethodRepository`: `listConfirmed(string $userId): list<MethodRecord>`, `find(string $userId, string $methodId): ?MethodRecord`, `insert(MethodRecord $m): void`, `confirm(string $methodId): void`, `markUsed(string $methodId, int $step): void`, `delete(string $userId, string $methodId): void`, `deleteAllForUser(string $userId): void`, `deleteUnconfirmedOlderThan(\DateTimeImmutable $t): void`
  - `RecoveryCodeRepository`: `replaceAll(string $userId, list<string> $hashes): void`, `listUnused(string $userId): list<array{id: string, hash: string}>`, `markUsed(string $id): void`, `deleteAllForUser(string $userId): void`
  - `TrustedDeviceRepository`: `insert(TrustedDeviceRecord $d): void`, `findValid(string $userId, string $tokenHash, \DateTimeImmutable $now): ?TrustedDeviceRecord`, `listForUser(string $userId): list<TrustedDeviceRecord>`, `delete(string $userId, string $id): void`, `deleteAllForUser(string $userId): void`
  - `ChallengeRepository`: `insert(ChallengeRecord $c): void`, `findByTokenHash(string $hash): ?ChallengeRecord`, `incrementAttempts(string $id): int`, `markConsumed(string $id): void`, `setPendingMethod(string $id, string $methodId): void`
  - `UserStateRepository`: `get(string $userId): UserState` (liefert einen Default ohne DB-Zeile), `save(UserState $s): void` (Upsert)
  - Value-Objects sind `final readonly` mit Hex-IDs als `string`. Die Umwandlung hex↔bin passiert nur im Repository.

- [ ] **Step 1: Failing Tests**
  - Integrationstests gegen die Test-DB:
    - `testMethodRoundTripAndCascadeOnUserDelete`: Admin-User anlegen, Methode einfügen, User löschen, Methode weg.
    - `testUserStateDefaultWithoutRow`
    - `testUserStateUpsert`
    - `testChallengeAttemptsIncrementAtomically`
    - `testTrustedDeviceFindValidIgnoresExpired`
    - `testRecoveryReplaceAllRemovesOld`
  - `UninstallTest`:
    - `testUninstallDropsTables`
    - `testUninstallKeepsTablesWithKeepUserData`
- [ ] **Step 2: Tests rot sehen** (Standardlauf) → FAIL
- [ ] **Step 3: Implementieren**
  - Migration gemäß Tabelle, `updateDestructive` bleibt leer.
  - Repositories mit `Doctrine\DBAL\Connection`.
  - `incrementAttempts` per `UPDATE … SET attempts = attempts + 1`, danach `SELECT`.
- [ ] **Step 4: Tests grün** (Standardlauf) → PASS. Migration zusätzlich gegen die Dev-DB: `ddev exec bin/console database:migrate MuckiAdmin2FA --all`.
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 4: Secret-Verschlüsselung, TOTP, QR, Wiederherstellungscodes

**Files:**
- Create: `src/Crypto/SecretEncryptor.php`, `src/Crypto/SecretDecryptionException.php`, `src/Totp/TotpService.php`, `src/Totp/QrCodeRenderer.php`, `src/Recovery/RecoveryCodeService.php`
- Test: `tests/Crypto/SecretEncryptorTest.php`, `tests/Totp/TotpServiceTest.php`, `tests/Totp/QrCodeRendererTest.php`, `tests/Recovery/RecoveryCodeServiceTest.php`

**Interfaces:**
- Consumes: `RecoveryCodeRepository` (Task 3), `Defaults`
- Produces:
  - `SecretEncryptor::__construct(string $appSecret)`. In `services.xml` kommt das Argument aus `%env(APP_SECRET)%`.
  - `SecretEncryptor::encrypt(string $plain): string` und `decrypt(string $stored): string`. `decrypt` wirft bei falschem Schlüssel oder kaputten Daten `SecretDecryptionException`.
  - `TotpService::generateSecret(): string` (Base32, 160 Bit), `provisioningUri(string $secret, string $label, string $issuer): string`, `verify(string $secret, string $code, ?int $lastUsedStep, \DateTimeImmutable $now): ?int`. `verify` liefert den Treffer-Zeitschritt oder `null`.
  - `QrCodeRenderer::svg(string $uri): string`
  - `RecoveryCodeService::regenerate(string $userId): list<string>` (Klartext, nur dieses eine Mal), `consume(string $userId, string $input): bool`, `remaining(string $userId): int`

- [ ] **Step 1: Failing Tests**
  - `SecretEncryptorTest`:
    - `testRoundTrip`
    - `testCiphertextDiffersPerCall` (Nonce)
    - `testStoredFormatHasVersionPrefix`: beginnt mit `v1:`
    - `testDecryptWithOtherAppSecretThrows` (Review Focus 4)
    - `testDecryptGarbageThrows`
  - `TotpServiceTest` mit festem Secret und festen Zeitpunkten. Den Code erzeugt der Test über `OTPHP\TOTP::createFromSecret($secret)->at($ts)`.
    - `testAcceptsCurrentStep`, `testAcceptsPreviousAndNextStep`
    - `testRejectsTwoStepsAway`
    - `testRejectsReplayOfLastUsedStep`: Ist `lastUsedStep` gleich dem Treffer-Schritt, ist das Ergebnis `null`.
    - `testRejectsNonNumericAndWrongLength`
    - `testProvisioningUriContainsIssuerAndLabel`: `otpauth://totp/…issuer=…&period=30&digits=6`
  - `QrCodeRendererTest::testReturnsSvg`: beginnt mit `<?xml` oder `<svg` und enthält `</svg>`.
  - `RecoveryCodeServiceTest` mit Repository-Fake:
    - `testRegenerateReturnsTenUniqueCodesInFormat`: Regex `^[a-z2-7]{5}-[a-z2-7]{5}$`
    - `testStoresOnlyHashes`
    - `testConsumeIsSingleUse`
    - `testConsumeNormalisesInput`: Großschreibung, Leerzeichen und fehlender Bindestrich werden akzeptiert.
    - `testRegenerateInvalidatesOld`
- [ ] **Step 2: Tests rot sehen** (Unit-Lauf) → FAIL
- [ ] **Step 3: Implementieren**
  - Der Schlüssel entsteht per `hash_hkdf('sha256', $appSecret, SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'mucki_admin_2fa:v1')`. Das gespeicherte Format ist `v1:` + base64(nonce‖cipher).
  - TOTP prüft die Schritte t−1, t und t+1 per `at()` und `hash_equals`. Bei Gleichstand gewinnt der kleinste passende Schritt, der größer als `lastUsedStep` ist.
  - QR über Bacon `ImageRenderer` + `SvgImageBackEnd`, Größe 240.
- [ ] **Step 4: Tests grün** (Unit-Lauf) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 5: Richtlinie, gemerkte Geräte, Sperre nach Fehlversuchen

**Files:**
- Create: `src/Policy/Requirement.php`, `src/Policy/RequirementEvaluator.php`, `src/Device/TrustedDeviceService.php`, `src/Factor/LoginLockout.php`
- Test: `tests/Policy/RequirementEvaluatorTest.php`, `tests/Device/TrustedDeviceServiceTest.php`, `tests/Factor/LoginLockoutTest.php`

**Interfaces:**
- Consumes: `Settings`, `Clock`, `MethodRepository`, `UserStateRepository`, `TrustedDeviceRepository`
- Produces:
  - `enum Requirement { case NotRequired; case GraceHint; case Challenge; case SetupRequired; }`
  - `RequirementEvaluator::evaluate(string $userId): Requirement`. Setzt beim ersten Aufruf unter `required` den Wert `grace_started_at`, wenn er noch fehlt.
  - `TrustedDeviceService::remember(string $userId, ?string $userAgent): ?string`: liefert ein Klartext-Token, oder `null`, wenn `rememberDeviceDays` = 0.
  - `TrustedDeviceService::isTrusted(string $userId, ?string $token): bool`, `list(string $userId): list<TrustedDeviceRecord>`, `revoke(string $userId, string $deviceId): void`, `revokeAll(string $userId): void`
  - `LoginLockout::isLocked(string $userId): bool`, `registerFailure(string $userId): bool` (true = jetzt gesperrt), `reset(string $userId): void`

**Regeln für `evaluate`, in dieser Reihenfolge:**
1. Policy `off` → `NotRequired`.
2. Exempt → `NotRequired`.
3. Mindestens eine bestätigte Methode, egal welchen Typs und auch wenn sie nicht in `enabledMethods` steht → `Challenge`.
4. `optional` → `GraceHint`. Das ist ein Hinweis, kein Zwang.
5. `required`: `grace_started_at` setzen, falls leer. Liegt `now` unter `grace_started_at + gracePeriodDays` → `GraceHint`, sonst `SetupRequired`.

`grace_started_at` wird nie zurückgesetzt.

**LoginLockout:** 10 Fehlversuche innerhalb von 15 Minuten führen zu `locked_until = now + 15 min`. Ein erfolgreicher Faktor ruft `reset`.

- [ ] **Step 1: Failing Tests**
  - `RequirementEvaluatorTest` mit Fakes und `Clock`-Stub:
    - `testOffNeverRequires`
    - `testExemptNeverRequiresEvenWithMethods`
    - `testConfirmedMethodRequiresChallenge`
    - `testUnconfirmedMethodDoesNotCount`
    - `testDisabledMethodTypeStillChallenges` (Review Focus 3)
    - `testOptionalWithoutMethodGivesHint`
    - `testRequiredStartsGraceOnFirstLogin`
    - `testRequiredWithinGraceGivesHint`
    - `testRequiredAfterGraceRequiresSetup`
    - `testGraceZeroRequiresSetupImmediately`
    - `testResetAfterExpiredGraceRequiresSetup`: Der Zustand hat `grace_started_at` vor 30 Tagen und keine Methoden, erwartet wird `SetupRequired` (Review Focus 2).
    - `testPolicyToggleDoesNotRestartGrace`
  - `TrustedDeviceServiceTest`:
    - `testRememberDisabledWhenZeroDays`
    - `testTokenIsTrustedUntilExpiry`
    - `testTokenOfOtherUserNotTrusted`
    - `testOnlyHashIsStored`: sha256 als Hex
    - `testRevokeAll`
  - `LoginLockoutTest`:
    - `testLocksAfterTenFailuresInWindow`
    - `testWindowResetsAfterFifteenMinutes`
    - `testResetClearsCounter`
    - `testLockExpires`
- [ ] **Step 2: Tests rot sehen** (Unit-Lauf) → FAIL
- [ ] **Step 3: Implementieren** gemäß den Regeln oben. Device-Token: 32 Zufallsbytes, base64url.
- [ ] **Step 4: Tests grün** (Unit-Lauf) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 6: Challenge und Faktorprüfung

**Files:**
- Create: `src/Challenge/{Challenge,IssuedChallenge,ChallengeException,ChallengeService}.php`, `src/Factor/FactorVerifier.php`
- Test: `tests/Challenge/ChallengeServiceTest.php`, `tests/Factor/FactorVerifierTest.php`

**Interfaces:**
- Consumes: `ChallengeRepository`, `MethodRepository`, `SecretEncryptor`, `TotpService`, `RecoveryCodeService`, `LoginLockout`, `AuditLogger`, `Clock`
- Produces:
  - `ChallengeService::issue(string $userId, string $clientId, list<string> $scopes, string $purpose): IssuedChallenge`. `IssuedChallenge` hat `string $token` und `\DateTimeImmutable $expiresAt`.
  - `ChallengeService::resolve(string $token, string $clientId): Challenge`. Wirft `ChallengeException` mit dem Code `invalid`, `expired`, `consumed` oder `exhausted`.
  - `ChallengeService::registerFailure(Challenge $c): void` (ab 5 Versuchen `exhausted`), `consume(Challenge $c): void`, `attachPendingMethod(Challenge $c, string $methodId): void`
  - `Challenge` ist ein readonly Value-Object mit `id`, `userId`, `clientId`, `scopes`, `purpose`, `pendingMethodId`.
  - `enum FactorResult { case Ok; case Invalid; case Locked; }`
  - `FactorVerifier::verify(Challenge $c, string $method, string $code): FactorResult`. `$method` ist `totp` oder `recovery`. Bei `purpose=setup` prüft `totp` gegen die Pending-Methode und bestätigt sie bei Erfolg.

- [ ] **Step 1: Failing Tests**
  - `ChallengeServiceTest`:
    - `testIssueStoresOnlyHash`
    - `testResolveRejectsExpired`
    - `testResolveRejectsConsumed`
    - `testResolveRejectsOtherClient` (Review Focus 1)
    - `testFifthFailureExhausts`
    - `testTokenIsUrlSafe`
  - `FactorVerifierTest`:
    - `testValidTotpOkAndMarksStep`
    - `testInvalidTotpCountsFailureOnChallengeAndLockout`
    - `testRecoveryCodeOkLogsRecoveryUsed`
    - `testLockedUserGetsLockedWithoutCheckingCode`
    - `testUndecryptableSecretIsInvalidAndLogsError` (Review Focus 4)
    - `testSetupPurposeConfirmsPendingMethod`
    - `testSetupPurposeIgnoresOtherMethods`
    - `testUnknownMethodInvalid`
- [ ] **Step 2: Tests rot sehen** (Unit-Lauf) → FAIL
- [ ] **Step 3: Implementieren**
  - Token: 32 Zufallsbytes, base64url. In der DB liegt `hash('sha256', $token)`.
  - Bei `purpose=login` prüft TOTP alle bestätigten TOTP-Methoden des Users. Die erste, die passt, gewinnt.
- [ ] **Step 4: Tests grün** (Unit-Lauf) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 7: LoginGate und TwoFactorPasswordGrant

**Files:**
- Create: `src/OAuth/{LoginDecision,LoginGate,TwoFactorPasswordGrant,TwoFactorRequiredException,BearerUserResolver,ExternalTokenRemover,GrantRegistrar}.php`
- Modify: `src/Resources/config/services.xml`. `GrantRegistrar` bekommt das Tag `kernel.event_subscriber`, die Argumente sind `shopware.api.authorization_server`, `%shopware.api.access_token_ttl%` und `%shopware.api.refresh_token_ttl%`.
- Test: `tests/OAuth/LoginGateTest.php`, `tests/Integration/OAuth/PasswordGrantTest.php`

**Interfaces:**
- Consumes: `RequirementEvaluator`, `TrustedDeviceService`, `ChallengeService`, `Settings`, `UserStateRepository`, `AuditLogger`
- Produces:
  - `LoginDecision` ist ein readonly Value-Object mit `bool $issueToken`, `?IssuedChallenge $challenge`, `bool $setupRequired`, `list<string> $methods`, `?string $preferredMethod`.
  - `LoginGate::decide(string $userId, string $clientId, list<string> $scopes, array{device: ?string, bearerUserId: ?string} $hints): LoginDecision`
  - `TwoFactorRequiredException::fromDecision(LoginDecision $d): OAuthServerException` erzeugt HTTP 401 mit `errorType` `mucki_2fa_required` und dem Payload `{error, error_description, challenge, expires_in, methods, preferred_method, setup_required, remember_device_days}`.
  - `BearerUserResolver::resolve(): ?string` validiert über `SymfonyBearerTokenValidator::validateAuthorization()`. Es nimmt einen Klon des Main-Requests aus dem `RequestStack` und liest `PlatformRequest::ATTRIBUTE_OAUTH_USER_ID`. Bei jedem Fehler ist das Ergebnis `null`. In 6.7 hat der Validator einen zweiten Parameter, der wird nicht übergeben.
  - `ExternalTokenRemover::remove(string $userId): void` ruft unter 6.7 `Shopware\Core\Framework\Sso\UserService\UserService::removeExternalToken` auf. Unter 6.6 tut es nichts. Den Service holt ein Service-Locator (`?object`, `on-invalid="null"`).
  - `GrantRegistrar::onRequest(RequestEvent $e): void` registriert auf `kernel.request` mit Prio 127, nur für den Main-Request, `TwoFactorPasswordGrant` und `TwoFactorGrant` (Task 8).

**`LoginGate::decide`, in dieser Reihenfolge:**
1. `scope` enthält `user-verified` und `bearerUserId === $userId` → Token.
2. Je nach `RequirementEvaluator`:
   - `NotRequired` / `GraceHint` → Token.
   - `Challenge` → zuerst `TrustedDeviceService::isTrusted(device)`. Ist das Gerät gemerkt → Token, sonst Challenge mit `purpose=login`.
   - `SetupRequired` → Challenge mit `purpose=setup` und `setupRequired=true`, die Methodenliste ist `enabledMethods`.

**`TwoFactorPasswordGrant extends PasswordGrant`:**
- `respondToAccessTokenRequest` (Signatur wie League 8, Rückgabetyp `ResponseTypeInterface`) läuft so: `validateClient` → `validateUser` → `LoginGate::decide`.
  - Kein Token → `TwoFactorRequiredException` werfen.
  - Sonst: `ExternalTokenRemover::remove` und danach `parent::respondToAccessTokenRequest(...)`.
- `mucki_2fa_device` kommt aus dem Request-Body.

- [ ] **Step 1: Failing Tests**
  - `LoginGateTest` (unit):
    - `testNotRequiredIssuesToken`
    - `testChallengeWhenMethodConfigured`
    - `testTrustedDeviceSkipsChallenge`
    - `testUserVerifiedWithSameBearerSkips`
    - `testUserVerifiedWithoutBearerChallenges` (Review Focus 1)
    - `testUserVerifiedWithOtherUsersBearerChallenges` (Review Focus 1)
    - `testSetupRequiredListsEnabledMethods`
  - `PasswordGrantTest` (Integration, Browser gegen `POST /api/oauth/token`, `client_id=administration`):
    - `testUserWithoutTwoFactorGetsTokenAsBefore`
    - `testUserWithTotpGets401WithChallenge`: prüft `error`, `challenge`, `methods == ['totp']`, `expires_in == 300`, `remember_device_days == 30` und dass kein `access_token` vorhanden ist.
    - `testWrongPasswordStillInvalidGrant`
    - `testClientCredentialsUnaffected`: Integration anlegen → Token.
    - `testExemptUserWithTotpGetsToken`
    - `testPolicyOffIgnoresConfiguredTotp`
- [ ] **Step 2: Tests rot sehen** (Unit- und Standardlauf) → FAIL
- [ ] **Step 3: Implementieren** gemäß den Interfaces und Regeln oben.
- [ ] **Step 4: Tests grün** (beide Läufe) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 8: Grant `mucki_2fa` und Erweiterung der Token-Antwort

**Files:**
- Create: `src/OAuth/TwoFactorGrant.php`, `src/OAuth/TokenResponseExtras.php`, `src/OAuth/TokenResponseSubscriber.php`
- Test: `tests/Integration/OAuth/TwoFactorGrantTest.php`, `tests/OAuth/TokenResponseSubscriberTest.php`

**Interfaces:**
- Consumes: `ChallengeService`, `FactorVerifier`, `RecoveryCodeService`, `TrustedDeviceService`, `UserStateRepository`, `ExternalTokenRemover`, `AuditLogger`, `LoginLockout`
- Produces:
  - `TwoFactorGrant extends AbstractGrant`. `getIdentifier(): string` liefert `mucki_2fa`.
  - Request-Parameter: `client_id`, `challenge`, `method` (`totp`|`recovery`), `code`, `remember_device` (`1`/`0`).
  - `TokenResponseExtras` ist ein request-scoped Halter, der `Symfony\Contracts\Service\ResetInterface` implementiert:
    - `setDeviceToken(string $t): void`
    - `setRecoveryCodes(list<string> $c): void`
    - `all(): array<string, mixed>`
  - `TokenResponseSubscriber` hängt sich an `kernel.response` für die Route `api.oauth.token`, nur bei Status 200. Er ergänzt das JSON um `mucki_2fa_device` und `mucki_2fa_recovery_codes`, sofern gesetzt.

**Ablauf `respondToAccessTokenRequest`:**
1. Client validieren. Der Grant-Typ `password` geht an `ClientRepository::validateClient`. Dafür wird `validateClient` überschrieben und ruft `$this->clientRepository->validateClient($id, $secret, 'password')`.
2. `ChallengeService::resolve`. Bei `ChallengeException` → `OAuthServerException::invalidGrant` mit `hint` = Code.
3. `FactorVerifier::verify`. Bei `Invalid` → `registerFailure` und `invalidGrant`. Bei `Locked` → `OAuthServerException` 429 mit `errorType` `mucki_2fa_locked`.
4. Bei `Ok`:
   - Challenge verbrauchen und Lockout zurücksetzen.
   - `preferred_method` speichern.
   - Bei `purpose=setup` die Recovery-Codes erzeugen und an Extras übergeben.
   - Bei `remember_device=1` das Device-Token erzeugen und an Extras übergeben.
5. Scopes werden aus der Challenge übernommen. `finalizeScopes` läuft mit dem Grant-Typ `password`, damit `write` und gegebenenfalls `user-verified` erhalten bleiben.
6. `ExternalTokenRemover`, dann Access-Token und Refresh-Token ausgeben (Refresh-TTL wie beim Core).
7. `FactorSucceeded` loggen.

- [ ] **Step 1: Failing Tests**
  - `TwoFactorGrantTest` (Integration), der Ablauf ist jeweils Password-Grant → 401 → `mucki_2fa`:
    - `testValidTotpIssuesTokensWithWriteScope`: Das Token funktioniert für `POST /api/search/product` bzw. einen Schreibzugriff.
    - `testRefreshTokenFromTwoFactorLoginWorks`
    - `testWrongCodeIsInvalidGrantAndFifthFailureKillsChallenge`
    - `testChallengeCannotBeReused` (Review Focus 1)
    - `testExpiredChallengeRejected` (Clock-Stub) (Review Focus 1)
    - `testRecoveryCodeLoginWorksAndIsSingleUse`
    - `testUndecryptableTotpFallsBackToRecovery`: Secret mit anderem Schlüssel gespeichert, TOTP → `invalid_grant` ohne 500, Recovery → Token (Review Focus 4).
    - `testRememberDeviceReturnsTokenAndNextPasswordLoginSkipsChallenge`
    - `testSetupPurposeReturnsRecoveryCodes`: zehn Codes in `mucki_2fa_recovery_codes`.
    - `testLockedUserGets429`
  - `TokenResponseSubscriberTest` (unit):
    - `testAddsExtrasOnlyForTokenRoute`
    - `testLeavesErrorResponsesUntouched`
- [ ] **Step 2: Tests rot sehen** (beide Läufe) → FAIL
- [ ] **Step 3: Implementieren** gemäß dem Ablauf oben.
- [ ] **Step 4: Tests grün** (beide Läufe) → PASS
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 9: Verwaltung, Admin-API-Routen und CLI

**Files:**
- Create: `src/Management/TwoFactorManager.php`, `src/Controller/{SelfServiceController,ChallengeSetupController,UserAdminController}.php`, `src/Command/{ResetCommand,StatusCommand}.php`
- Modify: `src/Resources/config/routes.xml`, `services.xml`
- Test: `tests/Management/TwoFactorManagerTest.php`, `tests/Integration/Controller/{SelfServiceControllerTest,ChallengeSetupControllerTest,UserAdminControllerTest}.php`, `tests/Integration/Command/ResetCommandTest.php`

**Interfaces:**
- Consumes: alle Services aus Task 3 bis 6, `Settings`, `RequirementEvaluator`, `AuditLogger`
- Produces:
  - `TwoFactorManager`:
    - `status(string $userId): array{policy: string, configured: bool, methods: list<array{id: string, type: string, name: ?string, lastUsedAt: ?string}>, recoveryRemaining: int, inGrace: bool, graceEndsAt: ?string, setupRequired: bool, exempt: bool}`
    - `startTotpSetup(string $userId, string $label): array{methodId: string, secret: string, uri: string, svg: string}`
    - `confirmTotpSetup(string $userId, string $methodId, string $code): ?list<string>`: liefert bei der ersten Methode die Recovery-Codes, bei weiteren `[]`, bei falschem Code `null`.
    - `removeMethod(string $userId, string $methodId): void`: Wird die letzte Methode entfernt, werden auch Recovery-Codes und Geräte entfernt.
    - `regenerateRecoveryCodes(string $userId): list<string>`
    - `reset(string $targetUserId, string $actor): void`: entfernt Methoden, Codes und Geräte. `grace_started_at` bleibt.
    - `setExempt(string $targetUserId, bool $exempt, string $actorUserId): void`

**Routen** (Prefix `/api/_action/mucki-admin-2fa`):

| Methode + Pfad | Schutz | Zweck |
|---|---|---|
| `GET /me` | eingeloggt | `status` des eigenen Users |
| `POST /me/totp` | `user-verified`-Scope | `startTotpSetup` |
| `POST /me/totp/{methodId}/confirm` | `user-verified` | `confirmTotpSetup`; 400 bei falschem Code |
| `DELETE /me/methods/{methodId}` | `user-verified` | `removeMethod` |
| `POST /me/recovery-codes` | `user-verified` | `regenerateRecoveryCodes`; nur wenn eine Methode existiert |
| `GET /me/devices`, `DELETE /me/devices/{id}` | eingeloggt | gemerkte Geräte |
| `POST /challenge/totp` | `auth_required=false`, Body `challenge` | nur bei `purpose=setup`; `startTotpSetup` + `attachPendingMethod`; liefert `secret`, `uri`, `svg` |
| `GET /users/status?ids[]=…` | `user:read` | Liste `{userId: {configured, exempt, inGrace}}` |
| `POST /users/{userId}/reset` | `mucki_admin_2fa.reset` | Reset |
| `POST /users/{userId}/exempt` Body `{exempt: bool}` | `mucki_admin_2fa.exempt` | Service-Konto |

**Regeln**
- Die Prüfung `user-verified` liest `PlatformRequest::ATTRIBUTE_OAUTH_SCOPES`.
- Reset und Exempt am eigenen User → 403.
- Ziel mit `admin=true`, ausgeführt von einem Nicht-Admin → 403.
- Fehlerantworten nutzen das Shopware-Fehlerformat.

**CLI**
- `mucki:admin-2fa:reset <username>` ruft `reset` mit `actor=cli`. Unbekannter User → Exit-Code 1.
- `mucki:admin-2fa:status [<username>]` gibt eine Tabelle aus: Username, Admin, 2FA, Methoden, Exempt, Frist bis.

- [ ] **Step 1: Failing Tests**
  - `TwoFactorManagerTest` (unit, Fakes):
    - `testConfirmFirstMethodReturnsRecoveryCodes`
    - `testConfirmSecondMethodReturnsEmpty`
    - `testWrongCodeReturnsNull`
    - `testRemoveLastMethodClearsCodesAndDevices`
    - `testResetKeepsGraceStart` (Review Focus 2)
    - `testResetLogsActor`
    - `testSetExemptLogs`
  - Controller (Integration, Admin-Browser):
    - `testMeRequiresLogin`
    - `testTotpSetupRequiresUserVerifiedScope`: normales Token → 403
    - `testFullSelfServiceSetupFlow`
    - `testChallengeSetupRejectsLoginPurpose`
    - `testChallengeSetupFlowThenMucki2faGrantIssuesToken`: Pflicht und Frist abgelaufen, Password → 401 `setup_required`, `/challenge/totp`, Grant mit Code → Token + Recovery-Codes.
    - `testResetRequiresPrivilege`
    - `testCannotResetSelf`
    - `testNonAdminCannotResetAdmin`
    - `testExemptRequiresPrivilege`
    - `testUsersStatusBulk`
  - `ResetCommandTest`:
    - `testResetByUsername`
    - `testUnknownUserExitCodeOne`
- [ ] **Step 2: Tests rot sehen** (beide Läufe) → FAIL
- [ ] **Step 3: Implementieren** gemäß Interfaces, Routen und Regeln oben. Unbestätigte Methoden älter als 1 Tag entfernt `startTotpSetup` beiläufig.
- [ ] **Step 4: Tests grün** (beide Läufe) → PASS. PHPStan → 0 Fehler.
- [ ] **Step 5:** Snapshot, Zusammenfassung, Freigabe abwarten.

### Task 10: Admin-Spike (wegwerfen) – Bundle-Strategie für 6.6, 6.7 und master

**Files:** keine dauerhaften. Das Ergebnis ist ein Abschnitt „Admin-Bundle-Strategie“ in `CLAUDE.md` des Plugins.

Fragen, die der Spike beantworten muss:
1. Lädt ein in `sw67` (Vite) gebautes Bundle in `sw66`? Falls nein: Liegen beide Build-Artefakte (6.6 `Resources/public/administration/js/…`, 6.7 `Resources/public/administration/.vite/…`) konfliktfrei nebeneinander?
2. Funktioniert das Bundle in `muckidrive` (master, Vite)?
3. Welche Erweiterungspunkte gibt es in allen drei Admins?
   - Twig-Blöcke in `sw-login-login`, `sw-profile-index`, `sw-users-permissions-user-detail` und `sw-users-permissions-user-listing`.
   - `Shopware.Service('loginService')`.
   - Request-Interceptor auf dem `httpClient` (Axios).

- [ ] **Step 1:** Ein minimales Override pro Komponente schreiben (sichtbarer Marker-Text) und den Interceptor einbauen, der `mucki_2fa_device` an Password-Grant-Requests anhängt.
- [ ] **Step 2:** Bauen und im Browser prüfen: `sw66` (6.6.10.5), `sw67` (6.7.17.0), `muckidrive`. Builds laufen per `bin/build-administration.sh` im jeweiligen Projekt. In `sw67` gilt bei OOM der Workaround aus der Memory „Admin-Build OOM“.
- [ ] **Step 3:** Ergebnis in `CLAUDE.md` festhalten: Build-Befehle je Version, welche Artefakte ausgeliefert werden, die nutzbaren Blöcke je Komponente. Spike-Code verwerfen.
- [ ] **Step 4:** Zusammenfassung, Freigabe abwarten. Weicht das Ergebnis vom Plan ab, also werden andere Blöcke oder Komponenten nötig, werden Task 11 bis 13 angepasst, bevor es weitergeht.

### Task 11: Admin – zweiter Login-Schritt und erzwungene Einrichtung

**Files** (unter `src/Resources/app/administration/src/`):
- Create:
  - `main.js`
  - `service/mucki-admin-2fa.api.service.js` (registriert als `muckiAdmin2faApiService`)
  - `init/token-request-interceptor.js`
  - `extension/sw-login-login/index.js` und `sw-login-login.html.twig`
  - `component/mucki-2fa-login-step/` (index.js, twig, scss)
  - `component/mucki-2fa-totp-setup/` (wiederverwendet in Task 12)
  - `snippet/de-DE.json`, `snippet/en-GB.json`
- Test: Jest-Specs nur, wenn der Spike eine lauffähige Jest-Umgebung für Plugins in allen Projekten ergeben hat. Sonst gibt es eine manuelle Testliste in Step 2.

**Interfaces:**
- Consumes: Fehler-Payload aus Task 7, Grant `mucki_2fa` und `POST /challenge/totp` aus Task 8 bzw. 9
- Produces:
  - `muckiAdmin2faApiService` mit `exchange({challenge, method, code, rememberDevice})`, `startChallengeSetup(challenge)`, `me()`, `startTotp()`, `confirmTotp(id, code)`, `removeMethod(id)`, `regenerateRecoveryCodes()`, `devices()`, `revokeDevice(id)`, `usersStatus(ids)`, `resetUser(id)`, `setExempt(id, exempt)`
  - `localStorage`-Key `mucki-admin-2fa-device:<username>`

**Verhalten**
- **Interceptor:**
  - Bei `POST /oauth/token` mit `grant_type=password` hängt er `mucki_2fa_device` an, wenn ein Token für den Username gespeichert ist.
  - Bei `scope=user-verified` setzt er zusätzlich `Authorization: Bearer <aktuelles Token>`.
- **Login-Override:** Er fängt `mucki_2fa_required` ab und zeigt `mucki-2fa-login-step`:
  - Methodenauswahl, nur wenn mehr als eine Methode vorhanden ist. In Stufe 1 also TOTP oder Recovery.
  - Feld für einen 6-stelligen Code mit Autofokus und `autocomplete="one-time-code"`.
  - Link „Wiederherstellungscode verwenden“.
  - Checkbox „Dieses Gerät für {days} Tage merken“, ausgeblendet bei 0 Tagen. Die Tage kommen als `remember_device_days` im 401-Payload mit.
  - Bei Erfolg: `loginService.setBearerAuthentication({access, refresh, expiry})`, das Device-Token speichern, dann den normalen Erfolgsweg der Login-Komponente gehen (Weiterleitung). Den Einstiegspunkt dafür bestimmt der Spike.
- **`setup_required`:**
  - `mucki-2fa-totp-setup` zeigt QR-Code, Klartext-Secret und Code-Feld. Danach wird der Code per `exchange` mit `method=totp` geschickt.
  - Bei Erfolg folgt eine Recovery-Code-Ansicht mit „Kopieren“ und „Herunterladen (.txt)“ und dem Pflicht-Häkchen „Ich habe die Codes gesichert“, erst dann geht es weiter.
- **Fehlertexte** für ungültigen Code, abgelaufene Challenge (Link zurück zum Login) und Sperre (429).

- [ ] **Step 1:** Implementieren gemäß Spike-Ergebnis. Danach Builds in `sw66`, `sw67` und `muckidrive`.
- [ ] **Step 2: Manuelle Prüfung** in allen drei Admins, jeweils mit Ergebnis notieren:
  - Login ohne 2FA unverändert.
  - Login mit TOTP.
  - Falscher Code mit Meldung.
  - Login mit Recovery-Code.
  - „Gerät merken“, danach Logout und Login ohne Code.
  - Pflicht mit Frist 0 und erzwungener Einrichtung inklusive Recovery-Ansicht.
  - Abgelaufene Challenge (Challenge-TTL für den Test per DB-Update auf die Vergangenheit setzen).
- [ ] **Step 3:** Snapshot, Zusammenfassung mit Prüfprotokoll, Freigabe abwarten.

### Task 12: Admin – Profil-Tab und Hinweis

**Files:**
- Create: `extension/sw-profile-index/` (Tab und Route-Child laut Spike), `view/mucki-2fa-profile/` (index.js, twig, scss), `init/two-factor-hint.js`
- Modify: Snippets

**Verhalten**
- **Tab „Zwei-Faktor-Authentifizierung“:**
  - Status-Karte: aktiv / nicht eingerichtet / Frist bis {date} / befreit.
  - Methodenliste mit Name, Typ, „zuletzt genutzt“ und „Entfernen“.
  - „Authenticator-App hinzufügen“ über `mucki-2fa-totp-setup`. Bei der ersten Methode folgt danach die Recovery-Ansicht aus Task 11.
  - „Wiederherstellungscodes neu erzeugen“ mit Anzahl der verbleibenden Codes.
  - Liste der gemerkten Geräte mit „Widerrufen“.
- Ändernde Aktionen holen vorher per Core-Verify-Modal (`sw-verify-user-modal`) ein `user-verified`-Token und senden mit diesem.
- **Hinweis:** Nach dem Login einmal pro Sitzung (`sessionStorage`), wenn `me()` `configured=false` und Policy `optional` liefert oder `inGrace=true`:
  - Info-Notification „Schütze dein Konto mit Zwei-Faktor-Authentifizierung“ bzw. „Zwei-Faktor-Authentifizierung ist ab {date} Pflicht“.
  - Die Aktion führt zum Profil-Tab.
  - Bei Policy `off` erscheint kein Hinweis.

- [ ] **Step 1:** Implementieren, danach Builds in allen drei Projekten.
- [ ] **Step 2: Manuelle Prüfung** in allen drei Admins:
  - TOTP hinzufügen, inklusive Abbruch im Verify-Modal.
  - Zweites Gerät als weitere TOTP-Methode hinzufügen.
  - Methode entfernen.
  - Letzte Methode entfernen, danach sind Codes und Geräte weg.
  - Codes neu erzeugen.
  - Gerät widerrufen.
  - Hinweis bei `optional` bzw. in der Frist, kein Hinweis bei `off`.
- [ ] **Step 3:** Snapshot, Zusammenfassung mit Prüfprotokoll, Freigabe abwarten.

### Task 13: Admin – Benutzerverwaltung und ACL

**Files:**
- Create:
  - `acl/index.js`: Privilegien-Mapping in der Kategorie `additional_permissions`, Gruppe `mucki_admin_2fa`, Schlüssel `reset` → `['mucki_admin_2fa.reset']`, `exempt` → `['mucki_admin_2fa.exempt']`.
  - `extension/sw-users-permissions-user-detail/`
  - `extension/sw-users-permissions-user-listing/`
- Modify: Snippets

**Verhalten**
- **Detail:** Karte „Zwei-Faktor-Authentifizierung“ mit Status.
  - Button „2FA zurücksetzen“ mit Bestätigungsmodal. Sichtbar nur mit dem Recht `mucki_admin_2fa.reset`, nicht am eigenen User, und bei einem Ziel-Admin nur für Admins.
  - Schalter „Von der 2FA-Pflicht befreit (Service-Konto)“ mit dem Recht `mucki_admin_2fa.exempt` und denselben Einschränkungen.
  - Fehler 403 aus dem Backend werden als Notification angezeigt.
- **Listing:** Spalte bzw. Badge „2FA“ (aktiv / fehlt / befreit) über einen einzigen `usersStatus`-Aufruf pro Seite.

- [ ] **Step 1:** Implementieren, danach Builds in allen drei Projekten.
- [ ] **Step 2: Manuelle Prüfung** in allen drei Admins:
  - Rolle ohne Rechte: keine Buttons.
  - Rolle mit Reset: Reset eines Nicht-Admins funktioniert, ein Admin-Ziel ist ausgeblendet und per API 403.
  - Exempt setzen, danach kommt der Login dieses Users ohne Code durch.
  - Badge in der Liste.
  - Ein Reset bei Pflicht mit abgelaufener Frist führt zur erzwungenen Einrichtung (Review Focus 2).
- [ ] **Step 3:** Snapshot, Zusammenfassung mit Prüfprotokoll, Freigabe abwarten.

### Task 14: Kompatibilitätsläufe, Doku, Abschluss

**Files:**
- Create/Modify: `README.md` (de/en), `CHANGELOG.md` (`0.1.0`), `CLAUDE.md`, `.github/workflows/ci.yml`
- Test: alle Suites

**Inhalte**
- **README:**
  - Installation, Konfiguration (vier Keys), Login-Ablauf, Service-Konten, Notfall-Reset (UI und CLI).
  - Grenzen: SSO und fremde Identity-Provider sind ausgenommen, Integrationen ebenso. Wird `APP_SECRET` geändert, sind die TOTP-Secrets ungültig, dann hilft nur ein Reset.
  - Ohne Administration bleibt der Schutz aktiv, es fehlt nur die UI.
  - MuckiLog: Log-Datei `var/log/admin2fa.muwa.log`. Ist MuckiLog deaktiviert, wird nichts geloggt.
  - Hinweis für Skripte: auf Integrationen umstellen oder den User als Service-Konto markieren.
- **CI-Matrix:** 6.6 × PHP 8.3/8.4 und 6.7 × PHP 8.3/8.4/8.5 mit Unit-Lauf und PHPStan. Integration auf 6.6/8.4 und 6.7/8.5. Als Vorlage dient die CI eines vorhandenen Mucki-Plugins, falls eines eine hat, sonst `shopware/github-actions`.

- [ ] **Step 1:** In `sw66` einbinden (`composer require muckiware/admin-2fa-plugin:@dev` per Path-Repo, Plugin installieren) und dort den Standardlauf ausführen → PASS. Abweichungen zwischen League 8 und 9 werden hier behoben, Tests ergänzen, falls etwas fehlt.
- [ ] **Step 2:** Unit-Lauf unter PHP 8.5 in `sw67` (falls die DDEV-PHP-Version abweicht, per `ddev config --php-version=8.5` temporär oder in der CI) → PASS.
- [ ] **Step 3:** Doku und CI-Datei schreiben.
- [ ] **Step 4: Abschluss-Review** mit dem Skill `superpowers:requesting-code-review` über den gesamten Arbeitsbaum, mit Fokus auf die Anti-Ziele aus §2 des Specs.
- [ ] **Step 5:** Abschlussbericht schreiben: angefasste Dateien, was verifiziert ist und in welchen Umgebungen, was offen ist (Stufe 2/3). Der User committet.
