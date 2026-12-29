'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
    normalizePublicBaseUrl,
    serializeForInlineScript
} = require('../services/security');

test('inline script serialization neutralizes HTML and JavaScript line terminators', () => {
    const value = '</script><script>alert("xss")</script>&\u2028\u2029';
    const serialized = serializeForInlineScript(value);

    assert.equal(serialized.includes('</script>'), false);
    assert.equal(serialized.includes('<'), false);
    assert.equal(serialized.includes('>'), false);
    assert.equal(serialized.includes('&'), false);
    assert.equal(serialized.includes('\u2028'), false);
    assert.equal(serialized.includes('\u2029'), false);
    assert.equal(JSON.parse(serialized), value);
});

test('public reset URL is normalized without using request headers', () => {
    assert.equal(
        normalizePublicBaseUrl('https://manage.drowsyvocals.com///', { requireHttps: true }),
        'https://manage.drowsyvocals.com'
    );
});

test('insecure and credential-bearing public reset URLs are rejected in production', () => {
    assert.throws(
        () => normalizePublicBaseUrl('http://manage.drowsyvocals.com', { requireHttps: true }),
        /HTTPS/
    );
    assert.throws(
        () => normalizePublicBaseUrl('https://user:password@example.com', { requireHttps: true }),
        /credentials/
    );
    assert.throws(
        () => normalizePublicBaseUrl('javascript:alert(1)', { requireHttps: true }),
        /HTTP or HTTPS/
    );
});
