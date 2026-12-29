'use strict';

function serializeForInlineScript(value) {
    const serialized = JSON.stringify(value);
    if (serialized === undefined) return 'null';

    return serialized
        .replace(/</g, '\\u003c')
        .replace(/>/g, '\\u003e')
        .replace(/&/g, '\\u0026')
        .replace(/\u2028/g, '\\u2028')
        .replace(/\u2029/g, '\\u2029');
}

function normalizePublicBaseUrl(value, { requireHttps = false } = {}) {
    const rawValue = String(value || '').trim();
    if (!rawValue) return '';

    const url = new URL(rawValue);
    if (!['http:', 'https:'].includes(url.protocol)) {
        throw new Error('Public base URL must use HTTP or HTTPS.');
    }
    if (requireHttps && url.protocol !== 'https:') {
        throw new Error('Public base URL must use HTTPS in production.');
    }
    if (url.username || url.password || url.search || url.hash) {
        throw new Error('Public base URL must not contain credentials, a query string, or a fragment.');
    }

    return `${url.origin}${url.pathname}`.replace(/\/+$/, '');
}

module.exports = {
    normalizePublicBaseUrl,
    serializeForInlineScript
};
