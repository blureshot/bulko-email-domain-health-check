const fs = require('node:fs');
const path = require('node:path');
const { inspectDomain } = require('./src/checks');

function input(name, required = false) {
	const key = `INPUT_${name.toUpperCase()}`;
	const value = String(process.env[key] || process.env[key.replace(/-/g, '_')] || '').trim();
	if (required && !value) throw new Error(`Input "${name.toLowerCase()}" is required.`);
	return value;
}

function commandValue(value) {
	return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function annotate(level, title, message) {
	process.stdout.write(`::${level} title=${commandValue(title)}::${commandValue(message)}\n`);
}

function setOutput(name, value) {
	if (!process.env.GITHUB_OUTPUT) return;
	const delimiter = `bulko_${Date.now()}_${Math.random().toString(16).slice(2)}`;
	fs.appendFileSync(process.env.GITHUB_OUTPUT, `${name}<<${delimiter}\n${value}\n${delimiter}\n`);
}

function markdown(report) {
	const icon = { pass: '✅', warning: '⚠️', fail: '❌', skip: '➖' };
	const rows = report.checks
		.map((check) => `| ${icon[check.status]} ${check.label} | ${check.status} | ${check.message.replace(/\|/g, '\\|')} |`)
		.join('\n');
	return `## Bulko email domain health: ${report.domain}\n\n**Score:** ${report.score}/100 · **Status:** ${report.status}\n\n| Check | Result | Details |\n| --- | --- | --- |\n${rows}\n`;
}

async function run() {
	try {
		const domain = input('DOMAIN', true);
		const selectors = input('DKIM-SELECTORS')
			.split(',')
			.map((selector) => selector.trim())
			.filter(Boolean);
		const failOn = input('FAIL-ON') || 'critical';
		if (!['critical', 'warning', 'never'].includes(failOn)) {
			throw new Error('Input "fail-on" must be critical, warning, or never.');
		}

		const report = await inspectDomain(domain, { selectors });
		const json = JSON.stringify(report);
		const mx = report.checks.find((check) => check.id === 'mx');
		const mxHosts = (mx?.details?.records || []).map((record) => record.exchange).join(',');
		setOutput('status', report.status);
		setOutput('score', report.score);
		setOutput('report', json);
		setOutput('mx-hosts', mxHosts);

		for (const check of report.checks) {
			if (check.status === 'fail') annotate('error', `${check.label} check failed`, check.message);
			if (check.status === 'warning') annotate('warning', `${check.label} check`, check.message);
		}
		process.stdout.write(`${markdown(report)}\n`);
		if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown(report));

		const reportFile = input('REPORT-FILE');
		if (reportFile) {
			const resolved = path.resolve(reportFile);
			fs.mkdirSync(path.dirname(resolved), { recursive: true });
			fs.writeFileSync(resolved, `${JSON.stringify(report, null, 2)}\n`);
		}

		if (failOn === 'critical' && report.summary.failures > 0) process.exitCode = 1;
		if (failOn === 'warning' && (report.summary.failures > 0 || report.summary.warnings > 0)) {
			process.exitCode = 1;
		}
	} catch (error) {
		annotate('error', 'Bulko domain health check failed', error.message || String(error));
		process.exitCode = 1;
	}
}

if (require.main === module) run();

module.exports = { markdown, run };
