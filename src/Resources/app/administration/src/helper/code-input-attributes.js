/**
 * Sets the browser hints on the <input> inside an mt-text-field.
 *
 * mt-text-field has no autocomplete prop in Meteor 3.x (Shopware 6.6) and passes unknown attributes to its root
 * <div>, not to the <input>. So the attributes are set on the input directly; this works the same in 6.6, 6.7
 * and master. "one-time-code" lets password managers and iOS/Android offer the TOTP code; recovery codes get
 * "off" (they are not one-time codes from an app).
 */
export default function applyCodeInputAttributes(input, autocomplete) {
    if (!input || typeof input.setAttribute !== 'function') {
        return;
    }

    input.setAttribute('autocomplete', autocomplete);
    input.setAttribute('autocapitalize', 'off');
    input.setAttribute('spellcheck', 'false');
    if (autocomplete === 'one-time-code') {
        input.setAttribute('inputmode', 'numeric');
    } else {
        input.removeAttribute('inputmode');
    }
}
