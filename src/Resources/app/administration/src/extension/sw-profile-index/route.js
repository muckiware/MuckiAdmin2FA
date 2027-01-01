/**
 * Child route of the profile (sw.profile.index) for the tab "Two-factor authentication".
 *
 * Added by a route middleware (spike Task 10, valid in 6.6, 6.7 and master): the middleware sees every module
 * route before it is handed to the router and appends the child once. No meta.privilege: the parent route
 * already requires user.update_profile, and the 2FA self-service itself only needs a login.
 */
export const PROFILE_ROUTE_NAME = 'sw.profile.index.muckiAdmin2fa';
const PARENT_ROUTE_NAME = 'sw.profile.index';
const PATH_SEGMENT = 'mucki-admin-2fa';

export function addProfileChildRoute(route) {
    if (route?.name !== PARENT_ROUTE_NAME || !Array.isArray(route.children)) {
        return;
    }
    if (route.children.some((child) => child.name === PROFILE_ROUTE_NAME)) {
        return;
    }

    route.children.push({
        name: PROFILE_ROUTE_NAME,
        path: `${route.path}/${PATH_SEGMENT}`,
        component: 'mucki-2fa-profile',
        isChildren: true,
        meta: {
            parentPath: PARENT_ROUTE_NAME,
        },
    });
}

export default function registerProfileRoute() {
    Shopware.Module.register('mucki-admin-2fa-profile', {
        type: 'plugin',
        name: 'mucki-admin-2fa-profile',
        title: 'mucki-admin-2fa.profile.tabTitle',
        description: 'mucki-admin-2fa.profile.tabTitle',
        color: '#9AA8B5',
        icon: 'regular-lock',

        routeMiddleware(next, currentRoute) {
            addProfileChildRoute(currentRoute);
            next(currentRoute);
        },
    });
}
