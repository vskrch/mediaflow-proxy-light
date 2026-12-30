const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

test('XC generator distinguishes short numeric usernames from ports', () => {
    const source = fs.readFileSync('static/url_generator.html', 'utf8');
    const inputs = {
        'xc-provider-url': 'https://panel.example/',
        'xc-username': '42',
        'xc-password': 'fixture',
        globalApiPassword: 'demo',
    };
    const output = {};
    const document = {
        getElementById: key => output[key] ??= {value: inputs[key], classList: {remove() {}}},
    };
    vm.runInNewContext(source.slice(source.indexOf('function base64UrlEncode('),
        source.indexOf('function copyXcField(')) + '\ngenerateXcConfig()', {
        document, btoa, TextEncoder, serverBaseUrl: () => 'https://local.example',
    });
    assert.equal(Buffer.from(output['xc-generated-username'].textContent, 'base64url').toString(),
        'v2:["https://panel.example","42","demo"]');
});

test('speedtest only inherits the local password on the same origin', () => {
    const values = [
        ['https://local.example/prefix', ''],
        ['https://other.example', ''],
        ['http://local.example', ''],
        ['https://local.example:8443', ''],
        ['https://other.example', 'explicit'],
    ];
    const document = {
        addEventListener() {},
        getElementById: () => ({value: 'local'}),
        querySelectorAll: () => values.map(([url, password]) => ({
            querySelector: key => ({value: {'.server-url': url, '.server-password': password, '.server-name': ''}[key]}),
        })),
    };
    const location = new URL('https://local.example/prefix/speedtest.html');
    const proto = vm.runInNewContext(fs.readFileSync('static/speedtest.js', 'utf8') +
        '\nMediaFlowSpeedTest.prototype', {document, window: {location}, URL});
    const instance = Object.create(proto);
    instance.collectServerConfigurations();
    assert.deepEqual(Array.from(instance.servers, s => s.api_password), ['local', null, null, null, 'explicit']);
});
