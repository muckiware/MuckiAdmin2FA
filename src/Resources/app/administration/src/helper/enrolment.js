import { formatDate } from './profile-status';

/**
 * Text of the enrolment audit of a method: "set up on {date} via {via} from IP {ip}".
 * entry: {at, via, ip} (user card, lastEnrolment) — methods of /me are mapped by the caller.
 * Methods confirmed before the audit columns existed have no via/IP: then only the date is shown.
 */
export function enrolmentText(vm, entry, keyFull, keyDateOnly) {
    const date = formatDate(entry?.at);
    if (!date) {
        return '';
    }
    if (!entry.via && !entry.ip) {
        return vm.$t(keyDateOnly, { date });
    }

    return vm.$t(keyFull, {
        date,
        via: viaLabel(vm, entry.via),
        ip: entry.ip || '-',
    });
}

export function viaLabel(vm, via) {
    if (via === 'login_setup' || via === 'profile') {
        return vm.$t(`mucki-admin-2fa.general.via.${via}`);
    }

    return via ? String(via) : '-';
}
