const assert = require('node:assert/strict');
const test = require('node:test');
const { inspectDomain, normalizeDomain } = require('../src/checks');

function resolver(records = {}) {
	return {
		resolveMx: async (name) => records[`MX:${name}`] || Promise.reject(Object.assign(new Error('not found'), { code: 'ENODATA' })),
		resolveTxt: async (name) => records[`TXT:${name}`] || Promise.reject(Object.assign(new Error('not found'), { code: 'ENODATA' })),
	};
}

const policyResponse = {
	ok: true,
	status: 200,
	text: async () => 'version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400\n',
};

test('normalizes international and trailing-dot domains', () => {
	assert.equal(normalizeDomain('BÜCHER.example.'), 'xn--bcher-kva.example');
});

test('rejects URLs and email addresses', () => {
	assert.throws(() => normalizeDomain('https://example.com'), /domain only/);
	assert.throws(() => normalizeDomain('person@example.com'), /domain only/);
});

test('returns a perfect report for a complete configuration', async () => {
	const records = {
		'MX:example.com': [{ priority: 10, exchange: 'mail.example.com' }],
		'TXT:example.com': [['v=spf1 include:_spf.example.com -all']],
		'TXT:_dmarc.example.com': [['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']],
		'TXT:mail._domainkey.example.com': [['v=DKIM1; k=rsa; p=abc123']],
		'TXT:_mta-sts.example.com': [['v=STSv1; id=20260721']],
		'TXT:_smtp._tls.example.com': [['v=TLSRPTv1; rua=mailto:tls@example.com']],
	};
	const report = await inspectDomain('example.com', {
		resolver: resolver(records),
		selectors: ['mail'],
		fetchImpl: async () => policyResponse,
	});

	assert.equal(report.status, 'pass');
	assert.equal(report.score, 100);
	assert.deepEqual(report.summary, { passed: 6, warnings: 0, failures: 0 });
});

test('marks missing MX as critical and missing policies as warnings', async () => {
	const report = await inspectDomain('example.com', {
		resolver: resolver(),
		selectors: ['default'],
		fetchImpl: async () => ({ ok: false, status: 404, text: async () => '' }),
	});

	assert.equal(report.status, 'fail');
	assert.equal(report.summary.failures, 1);
	assert.equal(report.summary.warnings, 5);
	assert.equal(report.checks.find((check) => check.id === 'mx').message, 'No MX record is published.');
});

test('detects duplicate SPF and monitoring-only DMARC', async () => {
	const records = {
		'MX:example.com': [{ priority: 10, exchange: 'mail.example.com' }],
		'TXT:example.com': [['v=spf1 -all'], ['v=spf1 include:other.example -all']],
		'TXT:_dmarc.example.com': [['v=DMARC1; p=none']],
	};
	const report = await inspectDomain('example.com', {
		resolver: resolver(records),
		selectors: [],
		fetchImpl: async () => policyResponse,
	});

	assert.equal(report.checks.find((check) => check.id === 'spf').status, 'warning');
	assert.match(report.checks.find((check) => check.id === 'dmarc').message, /monitoring only/);
});
