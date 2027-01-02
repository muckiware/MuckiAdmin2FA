# MuckiAdmin2FA — Claude context

Two-factor login (TOTP, e-mail code) for the Shopware 6 administration. Namespace `MuckiAdmin2FA\`, not `LightsOn\`.
Stage 1 (core + TOTP, 0.1.x) and stage 2 (e-mail code, 0.2.0) are done; stage 3 (passkeys) gets its own plan.
Specs: `docs/superpowers/specs/2026-12-31-muckiadmin2fa-design.md` (base) and `…2027-01-01-…stufe2-email-design.md`
(§11 lists where the code deviates); plans: `docs/superpowers/plans/…stufe1…`, `…stufe2-email…`.
The rulings that matter for future work are listed below.

- Package `muckiware/admin-2fa-plugin`, plugin class `MuckiAdmin2FA\MuckiAdmin2FA`, Shopware 6.6/6.7, PHP 8.3–8.5.
- Logging: every call passes `Defaults::DEFAULT_LOGGER_CONFIG` (`['muwa', 'admin2fa']`) as context; never log secrets, codes or tokens.
- Git: the user commits; Claude does not commit.

## Architecture (server)

- `OAuth/GrantRegistrar` (`kernel.request` prio 127, right after core `setupOAuth` 128) replaces the core `password`
  grant by `TwoFactorPasswordGrant` and adds `TwoFactorGrant` (`mucki_2fa`). Never decorate `GrantTypeFactory`
  (final/@internal). Overridden League methods keep the League-8 parameter types (6.6 = League 8.5, 6.7 = 9.5).
- `TwoFactorPasswordGrant` → `LoginGate::decide` (uses `Policy/RequirementEvaluator`, trusted device, bearer hint
  for `user-verified`) → `TwoFactorRequiredException` (401) or tokens. 6.7-only step `removeExternalToken` via
  `ExternalTokenRemover` (UserService injected `on-invalid="null"`). Correct password + challenge resets the core
  OAuth limiter (`OAuthRateLimitResetter`, keys differ 6.6/6.7).
- `TwoFactorGrant`: validates the client and finalises scopes **as `password`** (core repos only know that grant
  for `administration`), `FactorVerifier` reserves an attempt before checking (hard limit 5 also in parallel),
  `TwoFactorCompletion` consumes the challenge before tokens; `TwoFactorErrorSubscriber`/`TokenResponseSubscriber`
  render `mucki_2fa_*` top-level in both versions (6.6 core would not).
- Persistence: plain DBAL repositories behind `*Storage` interfaces (unit-test seams, in-memory fakes in
  `tests/Support`). Single-use/replay via conditional UPDATEs (`markUsed`, `markConsumed`, `reserveAttempt`);
  lockout atomic in SQL. Tables `mucki_admin_2fa_*`, FK `ON DELETE CASCADE` on `user`.
- `Management/TwoFactorManager` + controllers (`me`, `users`, `challenge/totp`, `challenge/email`) + CLI (`reset`,
  `status`). Split out of the manager: `EmailEnrolment` (profile + forced e-mail setup, `sendCode` maps throttled →
  429 / failed → 503), `EnrolmentGate` (operator gate for profile setups), `StatusReport` (`me`, `users/status`),
  `MethodConfirmation` (common end of a profile setup: confirm + audit + recovery codes + notifier),
  `PendingMethods` (stale cleanup, `replace` of a challenge's pending method).
- `Policy/SetupMethodOffer`: the one rule which types a forced setup offers (enabled ∩ implemented, e-mail only with
  `allowEmailOnly`, never empty → TOTP). `LoginGate::offeredSetupMethods()` and `EmailEnrolment` use it.
- `Email/*`: `EmailCodeService` (send/verify/hint on a resolved challenge; code only as HMAC bound to the challenge),
  `SendLimiter` (challenge gap/max 5, user gap/10 per hour, exact rollback), `CodeMailer` (renders template
  `mucki_admin_2fa.email_code`, mirrors core sender/delivery switches, no BCC, never throws, logs failures itself),
  `CodeTransport`/`MailTransport` (sync send via lazy `mailer.transports`, bypassing the message bus),
  `TwoFactorCodeEmail` (marker class) + `CodeMailFailureSubscriber` (stops `FailedMessageEvent` for code mails only,
  prio 100 > core 0), `UsableMethods` (`list()` = usable now, `configured()` = usable + undecryptable e-mail,
  `usability()` → enum `MethodUsability`; e-mail bound to the encrypted address fingerprint; logs
  `secret_undecryptable` once per method and request, `kernel.reset`), `SupersededEmailMethods` (after an e-mail
  confirm: deletes the user's other unusable e-mail methods, M3), `EmailAddress` (normalise/mask/fingerprint),
  `EmailChangeSubscriber` (`PreWriteValidationEvent` collects old addresses, `user.written` notifies) +
  `EmailChangeNotifier` (log + mail to the OLD address via core `MailService`, template
  `mucki_admin_2fa.email_changed`).
- Drift guards: `tests/OAuth/CoreDriftTest` (unit) and `tests/Integration/OAuth/CoreWiringDriftTest`. If they fail
  after a Shopware update, re-check the mirrored core code before adjusting the expected strings.

## Rulings that matter for future work

- Grace period starts once per user and is never reset (not by policy switch, not by reset). Reset also lifts the
  lock and deletes open challenges; a remembered device skips only the challenge, never `setupRequired`.
- Removing a method from `enabledMethods` only blocks new setups. `IMPLEMENTED_METHODS = ['totp', 'email']`; the
  operator gate is back: profile entry points (start, resend, confirm – re-checked) call
  `EnrolmentGate::assertCanEnrol` (403 `MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED`), the forced setup uses
  `SetupMethodOffer` (enforced in `/challenge/email` before a pending row is created and in `/challenge/totp` via
  `TwoFactorManager::startChallengeSetup`, M4). Both rules coincide for users without a usable method. Stage 3
  (passkeys) needs the same gate in its entry points.
- "Usable" ≠ "configured" ≠ "confirmed" (R26): offered/verifiable methods (`methods`, auto-send, `FactorVerifier`,
  `/challenge/email`, `users/status.types`, the profile gate) use `UsableMethods::list()`; the requirement decision
  (`RequirementEvaluator`), `configured` in `/me` and `users/status`, `removeMethod` (last one wipes recovery codes +
  devices) and `regenerateRecoveryCodes` use `configured()`. An e-mail method whose address changed stays in the DB
  but is unusable and not configured (derived, never flagged); one whose binding is undecryptable (APP_SECRET changed)
  is configured but unusable → 401 challenge with `methods: []`, only recovery code/reset, like TOTP with an
  undecryptable secret; the login step then opens the recovery code entry. Auto-send only when e-mail is the only
  usable type. "First method" (fresh recovery codes) = no usable confirmed method. Confirming a new e-mail method
  deletes the other unusable e-mail methods (audit `method_removed`).
- Send limits (R3/R7): a reservation counts immediately; a failed send is undone exactly
  (`ChallengeStorage::undoEmailReservation(id, previousLastSentAt)`, `UserStateStorage::releaseEmailSend` decrements
  the hourly count) but keeps the 60 s gap. Challenge exhausted → `retry_after` 0 (= new login). Callers must resolve
  the challenge (not consumed/expired) before `EmailCodeService::send`.
- R8 test seam: `CodeTransport` is a public service id; `src/Resources/config/services_test.xml` binds a recording
  fake from `tests/Support` (loaded by Shopware only in `APP_ENV=test`, export-ignored in `.gitattributes`, forbidden
  in the release zip by `tests/Artifacts/release-archive-test.sh`). `tests/TestBootstrap.php` registers the test PSR-4
  mapping **before** the kernel boots (Composer caches failed lookups; a cold container would break). Integration
  tests that can trigger code mails use the trait `tests/Integration/Support/CodeTransportTestBehaviour`.
- R9: no sender → failed (`email_code_failed`, reason `no_sender`); `core.staging` true → disabled in 6.6 and 6.7;
  `disableDelivery` → disabled. Disabled/failed is always reported to the user (401 `email_error`, 503), never silent.
- R13: `CodeMailer` never throws, so `EmailCodeService` does not clear the code in its catch (the catch only covers
  store failures). A correct password never turns into a 500 because of the e-mail side (auto-send catches Throwable
  → `send_failed`, `resend_in` 60).
- R14: confirming an e-mail setup requires the pending method to be bound to the current address; a profile
  challenge (purpose `profile`, TTL 600 s) is verified only by `/me/email/{id}/confirm`, never by the `mucki_2fa`
  grant (rejected before an attempt is reserved; `FactorVerifier` whitelists purposes).
- R16/R18: errors of `/challenge/email` and `/me/email*` are `ManagementException` codes
  (`__EMAIL_THROTTLED` 429 + `meta.retry_after`, `__EMAIL_FAILED` 503, `__METHOD_NOT_ALLOWED` 403); `mucki_2fa_*`
  names stay for the OAuth payload. No `Retry-After` header (core forwards headers only for OAuth exceptions).
- Pending rows are bounded (T6/R20/R21): at most one pending row per setup challenge (`PendingMethods::replace` →
  `MethodStorage::deleteUnconfirmed`; refused calls create nothing) and at most one pending e-mail row from the
  profile (older ones removed only after a successful send; pending methods of an open forced setup are spared).
  At most one e-mail method per user (checked at start and confirm, not atomic).
- R22: the address change notice goes out only if an e-mail method was usable with the OLD address and the normalised
  address changed; already unusable methods and change-back send nothing. R23: notice failures log
  `email_change_mail_failed` (separate from `email_code_failed`).
- `/users/status` answers `{users: {<id>: {configured, exempt, inGrace, types}}}` (spec adjusted; `types` = usable
  types). `lastEnrolment {at, via, ip}` only for callers with `mucki_admin_2fa.reset`.
- 401 `email_error: send_failed` also covers disabled delivery (`disableDelivery`, `core.staging`, no sender).
- Enrolment audit (follow-up 2): `MethodStorage::confirm(id, EnrolmentContext)` is a conditional UPDATE that also
  writes `confirmed_ip/_user_agent/_via`; `Enrolment/EnrolmentNotifier` (log `method_enrolled` + mail via core
  `MailService`, never throws) runs after the tokens (`TwoFactorCompletion::succeeded`) or after the profile confirm.
  Mail template type `mucki_admin_2fa.method_enrolled` (migration, removed on uninstall without keepUserData); the core
  renders the HTML part with autoescape, so no `|e` in the template. 6.6 `MailService::send` needs the keys
  `salesChannelId` and `senderName` present.
- Exempt users never get a second factor; only admins can reset/exempt admins; nobody acts on themselves.
- `phpunit.xml` forces a 64-char test `APP_SECRET` (HS256 JWT needs ≥ 256 bit). Changing `APP_SECRET` makes TOTP
  secrets and e-mail bindings undecryptable (recovery code / reset; R26: they still count as configured).
- Admin JS: no `:help-text` in `sw-modal`; `$t(key, {...})`; `mt-text-field` has no `autocomplete` prop in 6.6
  (Meteor 3) → `helper/code-input-attributes.js` sets it on the `<input>`; buttons inside forms need `type="button"`.
  `mt-checkbox` uses `:checked`/`@update:checked` (6.6-compatible, 6.7 logs a deprecation warning).

## Tests

Only via `ddev exec` (run `ddev mutagen sync` first); data providers are `static`; new unit test files go into
`phpunit.unit.xml`.
- Unit: `ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpunit -c phpunit.unit.xml"`
- Standard (integration): `ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA"`
- PHPStan: `ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpstan analyse -c phpstan.neon"`
- Integration token requests must send the payload also as JSON body: the test browser sets
  `CONTENT_TYPE: application/json`, and the 6.6 PSR bridge then ignores form parameters ("unsupported grant type").
- `services_test.xml` replaces the mail transport in `APP_ENV=test` (forced by `phpunit.xml`); never ship it.
- CI: `.github/workflows/ci.yml` (matrix 6.6 × 8.3/8.4, 6.7 × 8.3/8.4/8.5; integration on 6.6/8.4 and 6.7/8.5).

## Environments

- `sw67` (6.7.17, PHP 8.3, Vite): development shop, plugin under `custom/static-plugins` (composer path repo).
- `sw66` (6.6.10.5, PHP 8.3 since Task 14, Webpack): plugin is a **copy** in `sw66/custom/static-plugins/MuckiAdmin2FA`
  (symlinks to sw67 are invisible in the Mutagen container), required via `composer require
  muckiware/admin-2fa-plugin:@dev`. Refresh: `rsync -a --delete --exclude .git --exclude vendor --exclude .superpowers
  --exclude node_modules --exclude var --exclude .phpunit.result.cache --exclude composer.lock --exclude src/Resources/public
  sw67/custom/static-plugins/MuckiAdmin2FA/ sw66/custom/static-plugins/MuckiAdmin2FA/`, then `ddev mutagen sync` in sw66.
  `LightsOnAdminTheme` there collapses every `mt-checkbox` (height 0) after login – a theme issue, not the plugin's.
- `muckidrive` (master 0.2.x, PHP 8.4): only temporary copies, full rollback afterwards; otphp/bacon are not
  installed there (setup fails closed with "could not start setup"). The sw67 Vite artefact runs unchanged.

## Admin-Bundle-Strategie

Ergebnis des Spikes (Task 10, 31.12.2026), geprüft in `sw66` (6.6.10.5, Webpack), `sw67` (6.7.17, Vite) und `muckidrive` (master 0.2.x, Vite).

**Ein Quellcode, zwei Artefakte** (technischer Name `mucki-admin2-f-a`, Ziel `src/Resources/public/administration/`):
- 6.7 + master: Vite → `.vite/entrypoints.json`, `.vite/manifest.json`, `assets/mucki-admin2-f-a-<hash>.js`. Ein in `sw67` gebautes Artefakt läuft unverändert in master.
- 6.6: Webpack → `js/mucki-admin2-f-a.js`. 6.6 lädt Vite-Artefakte nicht (nur mit Feature `ADMIN_VITE`, das aus ist).
- Beide liegen konfliktfrei nebeneinander. **Reihenfolge: erst Vite, dann Webpack**, weil der Vite-Build `emptyOutDir: true` hat und `js/` löscht; Webpack lässt `.vite/` und `assets/` stehen. Keine eigenen statischen Dateien unter `public/administration/` ablegen.
- `src/Resources/public/` ist gitignored (wie in den anderen Mucki-Plugins): Release-Zip/CI muss beide Builds enthalten.

**Build-Befehle:**
- `sw67`: OOM-Workaround aus der Memory (var/plugins.json sichern, auf `Administration` + `MuckiAdmin2FA` reduzieren, `ddev exec env SHOPWARE_SKIP_BUNDLE_DUMP=1 bin/build-administration.sh`, Datei exakt zurück, `bundle:dump`, `assets:install`, `cache:clear`). Vorher `ddev mutagen sync`.
- `sw66`: gleicher Ablauf mit reduzierter var/plugins.json (Webpack, ca. 1 min). Achtung: Mutagen-Lag, var/plugins.json erst nach `ddev mutagen sync` lesen.
- Release/CI: `.github/workflows/release.yml` (Tag `vX.Y.Z`; PR = Probelauf) baut beide Artefakte plugin-only per `SHOPWARE_ADMIN_BUILD_ONLY_EXTENSIONS=1 SHOPWARE_SKIP_BUNDLE_DUMP=1 SHOPWARE_SKIP_ENTITY_SCHEMA_DUMP=1 SHOPWARE_SKIP_ASSET_COPY=1 bin/build-administration.sh` mit reduzierter var/plugins.json (lokal so auch ohne OOM, ~10 s), Zip-Prüfung `tests/Artifacts/release-archive-test.sh`. Das Zip bündelt ein Mini-`vendor/` (`.github/scripts/mini-vendor-composer.sh`: Plugin-requires ohne php/ext/shopware, alles was 6.6- UND 6.7-Shop ohne Plugin mitbringen → `replace`; `prepend-autoloader: false`), Smoke-Test `.github/scripts/vendor-smoke.sh`. Nicht `executeComposerCommands()` nutzen (löste beim Test-Reinstall `composer remove` in sw67 aus).
- `muckidrive`: nicht nötig (sw67-Artefakt läuft). Falls doch: nur Plugin bauen, im Container `cd vendor/muckiware/master/Resources/app/administration && VITE_MODE=production PROJECT_ROOT=/var/www/html npx ts-node -T build/plugins.vite.ts` mit reduzierter var/plugins.json. `bin/build-administration.sh` baut sonst den ungetrackten master-Baum mit.

**Login-Seite (wichtigster Befund):** Shopware lädt Plugin-Bundles auf der Login-Seite **nicht** (`bootLogin()` ohne `loadPlugins()`, in allen drei Admins). Ein `sw-login-login`-Override greift nur mit eigenem Loader:
- `src/Resources/views/administration/index.html.twig` mit `{% sw_extends '@Administration/administration/index.html.twig' %}`, Block `administration_login_scripts` (gibt es in 6.6, 6.7, master), `<script nonce="{{ cspNonce }}">`.
- 6.6 (Webpack): `app.js` ist ein klassisches Script und schon gelaufen, `Application.start()` folgt inline → Plugin-JS synchron davor einbinden (`<script src=…/js/mucki-admin2-f-a.js>`).
- 6.7/master (Vite): Entry ist ein deferred Module → offizieller Hook `window._swLoginOverrides.push(fn)`; darin `window.startApplication` wrappen und vor dem Original `import()` der Entry-JS-Dateien (plus CSS-Links) ausführen.
- Die Script-URLs serverseitig ermitteln (kleine Twig-Funktion: 6.7 `.vite/entrypoints.json`, 6.6 `js/…`), nicht per `fetch(entrypoints.json)` im Browser: der Browser-Cache lieferte nach einem Rebuild den alten Hash.
- Der Loader läuft bei jedem Seitenaufruf, also auch vor dem normalen Plugin-Laden: in 6.6 wird das Bundle zweimal ausgeführt, in Vite bei abweichender URL ebenfalls → **Guard** (`if (window.__muckiAdmin2faLoaded) return;`) ist Pflicht.
- Auf Top-Level des Bundles weder `Shopware.Context` noch `getContainer('init')` anfassen: in 6.6 vor dem Start → `this.State.get is not a function`, Login-Seite bleibt leer.

**Interceptor:** `Shopware.Application.addServiceProviderDecorator('loginService', (service) => { Shopware.Application.getContainer('init').httpClient.interceptors.request.use(fn); return service; })`. Der Decorator feuert beim ersten Zugriff auf `loginService` (in `startBootProcess`), weil der Loader das Bundle immer vor dem Start ausführt. In allen drei geprüft. `config.data` ist im Interceptor ein Objekt (zur Sicherheit auch String parsen). 6.6 schickt beim Login `scopes: 'write'` (Core-Tippfehler), 6.7/master `scope: 'write'`; `user-verified` heißt überall `scope`.

**Erweiterungspunkte (alle in 6.6, 6.7 und master im Browser geprüft):**

| Komponente | Hook | Hinweise |
|---|---|---|
| `sw-login-login` | Block `sw_login_login` (Wurzel): `<div v-if="step">…</div><template v-else>{% parent %}</template>`; Methode `handleLoginError(response)` | 401-Body ist flach: `response.response.data.error === 'mucki_2fa_required'`, `challenge`, `methods`, `setup_required`, `remember_device_days`. Vor `$super` abfangen: 6.6/master `createNotificationFromResponse` wirft sonst TypeError (liest `data.errors`). Erfolg: `loginService.setBearerAuthentication({access, refresh, expiry})`, `Shopware.Service('userActivityService').updateLastUserActivity()`, `sessionStorage.setItem('redirectFromLogin','true')`, dann `this.handleLoginSuccess()` (Weiterleitung + Reload). Nur 6.7: Block `sw_login_login_error`/`loginErrorMessage`, SSO-Blöcke. |
| `sw-profile-index` | Block `sw_profile_index_tabs_item_search_preferences` + `{% parent %}` + `<sw-tabs-item :route>`; Route per `Module.register(…, { routeMiddleware })` als Child von `sw.profile.index` | 6.7 mit Flag `v6.8.0.0`: `mt-tabs` über computed `profileTabs` → zusätzlich `profileTabs` überschreiben. In 6.7 steht der Tab vor „Datenschutzeinstellungen“ (der hat keinen Block). Child bekommt `user` u. a. als Props. |
| `sw-users-permissions-user-detail` | Block `sw_settings_user_detail_content_inner` + `{% parent %}` → eigene `mt-card` am Ende | `acl` ist injiziert. 6.7/master: bei SSO eigene Route `sw.users.permissions.user.sso.detail` mit `sw-sso-users-permission-user-detail` (nicht abgedeckt, SSO ist laut Spec Ausnahme). |
| `sw-users-permissions-user-listing` | Block `sw_settings_user_list_column_username_content` + `{% parent %}` → Badge | Spalten unterscheiden sich (6.7 hat `status`); Badge statt eigener Spalte. Liste steht in `this.user`, geladen in `getList()`. |
| `sw-inactivity-login` | `loginUserWithPassword()` | Ruft auch `loginByUsername`, schluckt den Fehler im `catch` → mit 2FA nicht abgedeckt (siehe Task 11). |

Meteor-Komponenten (`mt-card`, `mt-button`, `mt-banner`, `mt-text-field`) rendern in allen drei; Templates als JS-Strings oder `.html.twig`. `v-model` an `mt-text-field` unter 6.6 wurde nicht separat geprüft.

**Folgen für Task 11–13:** Task 11 braucht zusätzlich den Login-Loader (Twig-Template + Twig-Funktion für die Entry-URLs + Guard) und deckt `sw-inactivity-login` ab (mindestens: bei `mucki_2fa_required` zur normalen Login-Seite). Recovery-Codes kommen in der Token-Antwort (`mucki_2fa_recovery_codes`, `mucki_2fa_device`) und müssen angezeigt werden, bevor `handleLoginSuccess()` neu lädt. Task 12/13: Blöcke wie in der Tabelle, Profil-Route per `routeMiddleware`. Jest wurde nicht evaluiert → manuelle Testlisten.
