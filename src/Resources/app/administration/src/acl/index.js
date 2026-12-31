export const PRIVILEGE_RESET = 'mucki_admin_2fa.reset';
export const PRIVILEGE_EXEMPT = 'mucki_admin_2fa.exempt';

/**
 * ACL role group "Two-factor authentication" under "additional permissions" of the role detail.
 *
 * The core stores the selected role key ("mucki_admin_2fa.reset") together with the resolved privileges; the
 * privilege names equal the role keys, which is what the plugin routes check (Defaults::PRIVILEGE_*).
 * Both roles depend on users_and_permissions.viewer: reset and exempt are only reachable from the user detail,
 * which needs it anyway (the core resolves the dependency into user:read and friends when the role is saved).
 *
 * Called once behind the bundle guard (main.js). The privileges service is a plain object registered in app.js,
 * so this is safe before Application.start() (login page loader).
 */
export default function registerPrivileges() {
    Shopware.Service('privileges').addPrivilegeMappingEntry({
        category: 'additional_permissions',
        parent: null,
        key: 'mucki_admin_2fa',
        roles: {
            reset: {
                privileges: [PRIVILEGE_RESET],
                dependencies: ['users_and_permissions.viewer'],
            },
            exempt: {
                privileges: [PRIVILEGE_EXEMPT],
                dependencies: ['users_and_permissions.viewer'],
            },
        },
    });
}
