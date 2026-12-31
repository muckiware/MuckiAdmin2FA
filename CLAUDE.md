# MuckiAdmin2FA — Claude context

Two-factor login (TOTP) for the Shopware 6 administration. Namespace `MuckiAdmin2FA\`, not `LightsOn\`.
Skeleton, completed in a later task.

- Package `muckiware/admin-2fa-plugin`, plugin class `MuckiAdmin2FA\MuckiAdmin2FA`, Shopware 6.6/6.7, PHP 8.3–8.5.
- Logging: every call passes `Defaults::DEFAULT_LOGGER_CONFIG` (`['muwa', 'admin2fa']`) as context; never log secrets, codes or tokens.
- Tests only via `ddev exec` (run `ddev mutagen sync` first); data providers are `static`.
  Unit: `phpunit -c phpunit.unit.xml` in the plugin dir; standard: `./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA` from the project root.

## Admin-Bundle-Strategie

Ergebnis des Spikes (Task 10, 31.12.2026), geprüft in `sw66` (6.6.10.5, Webpack), `sw67` (6.7.17, Vite) und `muckidrive` (master 0.2.x, Vite). Details: `.superpowers/sdd/2026-12-31-muckiadmin2fa-stufe1-kern-totp/task-10-report.md`.

**Ein Quellcode, zwei Artefakte** (technischer Name `mucki-admin2-f-a`, Ziel `src/Resources/public/administration/`):
- 6.7 + master: Vite → `.vite/entrypoints.json`, `.vite/manifest.json`, `assets/mucki-admin2-f-a-<hash>.js`. Ein in `sw67` gebautes Artefakt läuft unverändert in master.
- 6.6: Webpack → `js/mucki-admin2-f-a.js`. 6.6 lädt Vite-Artefakte nicht (nur mit Feature `ADMIN_VITE`, das aus ist).
- Beide liegen konfliktfrei nebeneinander. **Reihenfolge: erst Vite, dann Webpack**, weil der Vite-Build `emptyOutDir: true` hat und `js/` löscht; Webpack lässt `.vite/` und `assets/` stehen. Keine eigenen statischen Dateien unter `public/administration/` ablegen.
- `src/Resources/public/` ist gitignored (wie in den anderen Mucki-Plugins): Release-Zip/CI muss beide Builds enthalten.

**Build-Befehle:**
- `sw67`: OOM-Workaround aus der Memory (var/plugins.json sichern, auf `Administration` + `MuckiAdmin2FA` reduzieren, `ddev exec env SHOPWARE_SKIP_BUNDLE_DUMP=1 bin/build-administration.sh`, Datei exakt zurück, `bundle:dump`, `assets:install`, `cache:clear`). Vorher `ddev mutagen sync`.
- `sw66`: gleicher Ablauf mit reduzierter var/plugins.json (Webpack, ca. 1 min). Achtung: Mutagen-Lag, var/plugins.json erst nach `ddev mutagen sync` lesen.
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
