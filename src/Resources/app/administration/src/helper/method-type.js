/**
 * Display label of a method type ("totp", "email"); unknown types are shown as they are.
 */
const KNOWN_TYPES = ['totp', 'email'];

export default function methodTypeLabel(vm, type) {
    const value = String(type ?? '');

    return KNOWN_TYPES.includes(value) ? vm.$t(`mucki-admin-2fa.general.methodType.${value}`) : value;
}
