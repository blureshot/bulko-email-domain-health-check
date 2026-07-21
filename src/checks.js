const { promises: dns } = require('node:dns');
const { domainToASCII } = require('node:url');

const WEIGHTS = {
	mx: 25,
	spf: 20,
	dmarc: 25,
	dkim: 15,
	mtaSts: 10,
	tlsRpt: 5,
};

function normalizeDomain(input) {
	const raw = String(input || '').trim().toLowerCase().replace(/\.$/, '');
	if (!raw || raw.includes('://') || /[/@\s]/.test(raw)) {
		throw new Error('Enter a domain only, for example example.com. Do not include a URL or email address.');
	}
	const domain = domainToASCII(raw);
	if (!domain || domain.length > 253 || !domain.includes('.')) {
		throw new Error('The domain is not valid.');
	}
	const validLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
	if (domain.split('.').some((label) => !validLabel.test(label))) {
		throw new Error('The domain is not valid.');
	}
	return domain;
}

function flattenTxt(records) {
	return records.map((chunks) => chunks.join(''));
}

async function txtRecords(resolver, hostname) {
	try {
		return { records: flattenTxt(await resolver.resolveTxt(hostname)) };
	} catch (error) {
		if (['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(error.code)) return { records: [] };
		return { records: [], error: error.message || String(error) };
	}
}

function result(id, label, status, message, details = {}) {
	return { id, label, status, message, details };
}

async function checkMx(domain, resolver) {
	try {
		const records = await resolver.resolveMx(domain);
		const usable = records
			.filter((record) => record.exchange && record.exchange !== '.')
			.sort((a, b) => a.priority - b.priority);
		if (usable.length === 0) {
			return result('mx', 'MX', 'fail', 'No usable MX record is published.', { records });
		}
		return result('mx', 'MX', 'pass', `${usable.length} mail exchanger(s) found.`, {
			records: usable,
		});
	} catch (error) {
		if (['ENODATA', 'ENOTFOUND', 'NXDOMAIN'].includes(error.code)) {
			return result('mx', 'MX', 'fail', 'No MX record is published.');
		}
		return result('mx', 'MX', 'fail', 'MX lookup failed.', { error: error.message || String(error) });
	}
}

async function checkSpf(domain, resolver) {
	const lookup = await txtRecords(resolver, domain);
	if (lookup.error) return result('spf', 'SPF', 'warning', 'SPF lookup could not be completed.', lookup);
	const records = lookup.records.filter((record) => /^v=spf1(?:\s|$)/i.test(record));
	if (records.length === 0) return result('spf', 'SPF', 'warning', 'No SPF policy is published.');
	if (records.length > 1) {
		return result('spf', 'SPF', 'warning', 'Multiple SPF records are published; publish one policy.', {
			records,
		});
	}
	return result('spf', 'SPF', 'pass', 'SPF policy found.', { record: records[0] });
}

async function checkDmarc(domain, resolver) {
	const lookup = await txtRecords(resolver, `_dmarc.${domain}`);
	if (lookup.error) return result('dmarc', 'DMARC', 'warning', 'DMARC lookup could not be completed.', lookup);
	const records = lookup.records.filter((record) => /^v=dmarc1(?:\s*;|$)/i.test(record));
	if (records.length === 0) return result('dmarc', 'DMARC', 'warning', 'No DMARC policy is published.');
	if (records.length > 1) {
		return result('dmarc', 'DMARC', 'warning', 'Multiple DMARC records are published.', { records });
	}
	const policy = records[0].match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)(?:\s*;|$)/i)?.[1]?.toLowerCase();
	if (!policy) return result('dmarc', 'DMARC', 'warning', 'DMARC record has no valid p= policy.', { record: records[0] });
	if (policy === 'none') {
		return result('dmarc', 'DMARC', 'warning', 'DMARC is monitoring only (p=none).', {
			record: records[0],
			policy,
		});
	}
	return result('dmarc', 'DMARC', 'pass', `DMARC enforcement is enabled (p=${policy}).`, {
		record: records[0],
		policy,
	});
}

async function checkDkim(domain, selectors, resolver) {
	if (selectors.length === 0) return result('dkim', 'DKIM', 'skip', 'DKIM check skipped: no selectors supplied.');
	const checks = await Promise.all(
		selectors.map(async (selector) => {
			const hostname = `${selector}._domainkey.${domain}`;
			const lookup = await txtRecords(resolver, hostname);
			const record = lookup.records.find((value) => /(?:^|;)\s*(?:v\s*=\s*dkim1|p\s*=)/i.test(value));
			return { selector, hostname, record, error: lookup.error };
		}),
	);
	const found = checks.filter((check) => check.record && !/(?:^|;)\s*p\s*=\s*(?:;|$)/i.test(check.record));
	if (found.length === 0) {
		return result('dkim', 'DKIM', 'warning', 'No active DKIM key was found for the supplied selectors.', {
			selectors,
			checks,
		});
	}
	return result('dkim', 'DKIM', 'pass', `Active DKIM key(s) found for: ${found.map((item) => item.selector).join(', ')}.`, {
		found,
	});
}

async function checkMtaSts(domain, resolver, fetchImpl) {
	const lookup = await txtRecords(resolver, `_mta-sts.${domain}`);
	const records = lookup.records.filter((record) => /^v=stsv1(?:\s*;|$)/i.test(record));
	if (lookup.error) return result('mtaSts', 'MTA-STS', 'warning', 'MTA-STS lookup could not be completed.', lookup);
	if (records.length === 0) return result('mtaSts', 'MTA-STS', 'warning', 'No MTA-STS TXT record is published.');

	try {
		const response = await fetchImpl(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, {
			signal: AbortSignal.timeout(8000),
			headers: { 'user-agent': 'Bulko-Email-Domain-Health-Check/1.0' },
		});
		const policy = response.ok ? await response.text() : '';
		if (!response.ok || !/^version:\s*STSv1\s*$/im.test(policy) || !/^mode:\s*(testing|enforce)\s*$/im.test(policy)) {
			return result('mtaSts', 'MTA-STS', 'warning', 'MTA-STS TXT exists, but the HTTPS policy is missing or invalid.', {
				record: records[0],
				httpStatus: response.status,
			});
		}
		return result('mtaSts', 'MTA-STS', 'pass', 'MTA-STS TXT and HTTPS policy are available.', {
			record: records[0],
		});
	} catch (error) {
		return result('mtaSts', 'MTA-STS', 'warning', 'MTA-STS TXT exists, but the HTTPS policy could not be fetched.', {
			record: records[0],
			error: error.message || String(error),
		});
	}
}

async function checkTlsRpt(domain, resolver) {
	const lookup = await txtRecords(resolver, `_smtp._tls.${domain}`);
	if (lookup.error) return result('tlsRpt', 'TLS-RPT', 'warning', 'TLS-RPT lookup could not be completed.', lookup);
	const record = lookup.records.find((value) => /^v=tlsrptv1(?:\s*;|$)/i.test(value));
	if (!record) return result('tlsRpt', 'TLS-RPT', 'warning', 'No TLS-RPT policy is published.');
	return result('tlsRpt', 'TLS-RPT', 'pass', 'TLS-RPT policy found.', { record });
}

function calculateScore(checks) {
	const available = checks.filter((check) => check.status !== 'skip');
	const totalWeight = available.reduce((sum, check) => sum + WEIGHTS[check.id], 0);
	const earned = available.reduce((sum, check) => {
		if (check.status === 'pass') return sum + WEIGHTS[check.id];
		if (check.status === 'warning') return sum + WEIGHTS[check.id] * 0.35;
		return sum;
	}, 0);
	return totalWeight ? Math.round((earned / totalWeight) * 100) : 0;
}

async function inspectDomain(input, options = {}) {
	const domain = normalizeDomain(input);
	const resolver = options.resolver || dns;
	const fetchImpl = options.fetchImpl || fetch;
	const selectors = (options.selectors || []).map((selector) => selector.trim()).filter(Boolean);
	const checks = await Promise.all([
		checkMx(domain, resolver),
		checkSpf(domain, resolver),
		checkDmarc(domain, resolver),
		checkDkim(domain, selectors, resolver),
		checkMtaSts(domain, resolver, fetchImpl),
		checkTlsRpt(domain, resolver),
	]);
	const failures = checks.filter((check) => check.status === 'fail').length;
	const warnings = checks.filter((check) => check.status === 'warning').length;
	return {
		domain,
		checkedAt: new Date().toISOString(),
		status: failures ? 'fail' : warnings ? 'warning' : 'pass',
		score: calculateScore(checks),
		summary: { passed: checks.filter((check) => check.status === 'pass').length, warnings, failures },
		checks,
	};
}

module.exports = { calculateScore, inspectDomain, normalizeDomain };
