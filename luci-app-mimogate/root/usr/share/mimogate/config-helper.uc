#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const DEFAULT_PORTS_FILE = '/usr/share/mimogate/proxy-ports.default';
const DEFAULT_PANEL_URL = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip';
const DEFAULT_DIRECT_DNS = '223.5.5.5';
const CN_CACHE = '/etc/mimogate/cn.nft';
const CN_DEFAULT = '/usr/share/mimogate/cn.nft';

function fail(msg) {
	warn(msg + '\n');
	exit(1);
}

function splitLines(text) {
	const lines = split(text, '\n');
	if (length(lines) && lines[length(lines) - 1] == '')
		pop(lines);
	return lines;
}

function unquoteYaml(s) {
	s = replace(s, /^[ \t]+/, '');
	s = replace(s, /[ \t]+#.*$/, '');
	s = replace(s, /[ \t]+$/, '');
	if (match(s, /^".*"$/))
		s = substr(s, 1, length(s) - 2);
	else if (match(s, /^'.*'$/))
		s = substr(s, 1, length(s) - 2);
	return trim(s);
}

function validIpv4(s) {
	if (type(s) != 'string')
		return false;
	const parts = split(s, '.');
	if (length(parts) != 4)
		return false;
	for (let p in parts) {
		if (!match(p, /^[0-9]{1,3}$/) || int(p) > 255)
			return false;
	}
	return true;
}

function parseIp4Cidr(s) {
	if (type(s) != 'string')
		return null;
	const m = match(s, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
	if (!m)
		return null;
	for (let i = 1; i <= 4; i++) {
		if (int(m[i]) > 255)
			return null;
	}
	if (m[6] != null && int(m[6]) > 32)
		return null;
	return m[5] ? s : s + '/32';
}

function parseIp6Cidr(s) {
	if (type(s) != 'string' || index(s, ':') < 0)
		return null;
	const parts = split(s, '/');
	if (length(parts) > 2)
		return null;
	const addr = parts[0];
	const pref = parts[1];
	if (pref != null && (!match(pref, /^[0-9]{1,3}$/) || int(pref) > 128))
		return null;
	if (!match(addr, /^[0-9a-fA-F:]+$/) || index(addr, ':::') >= 0)
		return null;
	const halves = split(addr, '::');
	if (length(halves) > 2)
		return null;
	let groups = 0;
	for (let h in halves) {
		if (!length(h))
			continue;
		for (let g in split(h, ':')) {
			if (!match(g, /^[0-9a-fA-F]{1,4}$/))
				return null;
			groups++;
		}
	}
	if ((length(halves) == 1 && groups != 8) || (length(halves) == 2 && groups >= 8))
		return null;
	return lc(pref != null ? addr + '/' + pref : addr + '/128');
}

function validIpOrCidr4(s) {
	return parseIp4Cidr(s) != null;
}

function validIpOrCidr6(s) {
	return parseIp6Cidr(s) != null;
}

function parsePortRange(tok, sep, forceRange) {
	const m = match(tok, /^([0-9]+)([:-]([0-9]+))?$/);
	if (!m)
		return null;
	const a = int(m[1]), b = (m[3] != null && m[3] != '') ? int(m[3]) : a;
	if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b)
		return null;
	return (forceRange || a != b) ? sprintf('%d%s%d', a, sep, b) : sprintf('%d', a);
}

function maskCidr4(cidr) {
	const parts = split(cidr, '/');
	if (length(parts) != 2 || !match(parts[1], /^[0-9]+$/))
		return '';
	let prefix = int(parts[1]);
	if (prefix < 1 || prefix > 32)
		return '';
	const octets = split(parts[0], '.');
	if (length(octets) != 4)
		return '';

	const out = [];
	for (let i = 0; i < 4; i++) {
		if (!match(octets[i], /^[0-9]+$/))
			return '';
		const val = int(octets[i]);
		if (val > 255)
			return '';
		let masked = 0;
		if (prefix >= 8) {
			masked = val;
			prefix -= 8;
		} else if (prefix > 0) {
			const step = 1 << (8 - prefix);
			masked = int(val / step) * step;
			prefix = 0;
		}
		push(out, sprintf('%d', masked));
	}
	return join('.', out) + '/' + parts[1];
}

function splitTokens(val) {
	if (type(val) == 'array')
		val = join(' ', val);
	if (type(val) != 'string')
		return [];
	return filter(split(val, /[, \t\r\n]+/), item => item != '');
}

function unique(arr) {
	const seen = {};
	const out = [];
	for (let item in arr) {
		if (!seen[item]) {
			seen[item] = true;
			push(out, item);
		}
	}
	return out;
}

function extractMatchTarget(ruleText) {
	const val = unquoteYaml(ruleText);
	const m = match(val, /^MATCH[ \t]*,[ \t]*([^,]+)(,.*)?$/i);
	if (!m)
		return '';
	const target = trim(m[1]);
	if (!length(target) || index([ 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE' ], uc(target)) >= 0)
		return '';
	return target;
}

function inspectFields(path) {
	const raw = fs.readfile(path);
	if (raw == null)
		fail('Could not read configuration file: ' + path);

	let yamlIpv6 = 0;
	let tproxyPort = 0;
	let hasTun = false;
	let tunOff = false;
	let dnsOn = false;
	let dnsPort = 0;
	let enhancedMode = '';
	let rawFakeIp4 = '';
	let rawFakeIp6 = '';
	let matchTarget = '';
	let firstGroupName = '';
	let firstProxyName = '';

	let wrapped = false;
	let inTun = false;
	let tunIndent = -1;
	let inDns = false;
	let dnsIndent = -1;
	let inRules = false;
	let inGroups = false;
	let inProxies = false;

	const lines = splitLines(raw);
	for (let i = 0; i < length(lines); i++) {
		let line = lines[i];
		if (i == 0)
			line = replace(line, /^\xef\xbb\xbf/, '');
		line = replace(line, /\r$/, '');

		if (match(line, /^x-mimogate-config:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			wrapped = true;
			continue;
		}
		if (wrapped && match(line, /^[^ \t#]/)) {
			wrapped = false;
			inTun = false;
			inDns = false;
			inRules = false;
			inGroups = false;
			inProxies = false;
		}
		if (wrapped && substr(line, 0, 2) == '  ')
			line = substr(line, 2);

		if (match(line, /^[^ \t#]/)) {
			const isSeqItem = match(line, /^-[ \t]/) != null;
			inTun = false;
			inDns = false;
			if (!isSeqItem) {
				inRules = false;
				inGroups = false;
				inProxies = false;
			}
		}

		let m;
		if ((m = match(line, /^ipv6:[ \t]*(.*)$/))) {
			yamlIpv6 = (lc(unquoteYaml(m[1])) == 'true') ? 1 : 0;
			continue;
		}
		if ((m = match(line, /^tproxy-port:[ \t]*(.*)$/))) {
			const v = unquoteYaml(m[1]);
			if (match(v, /^[0-9]+$/)) {
				const p = int(v);
				if (p == 0 || (p >= 1 && p <= 65535))
					tproxyPort = p;
			}
			continue;
		}
		if (match(line, /^tun:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			hasTun = true;
			tunOff = false;
			inTun = true;
			tunIndent = -1;
			continue;
		}
		if (inTun && !match(line, /^[ \t]*(#.*)?$/)) {
			const ind = match(line, /^([ \t]+)/);
			const ilen = ind ? length(ind[1]) : 0;
			if (tunIndent < 0)
				tunIndent = ilen;
			if (ilen == tunIndent) {
				const s = substr(line, tunIndent);
				if ((m = match(s, /^enable:[ \t]*(.*)$/))) {
					const ev = lc(unquoteYaml(m[1]));
					if (ev == 'false')
						tunOff = true;
					else if (ev == 'true')
						tunOff = false;
				}
			}
			continue;
		}
		if (match(line, /^dns:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			inDns = true;
			dnsIndent = -1;
			continue;
		}
		if (inDns && !match(line, /^[ \t]*(#.*)?$/)) {
			const ind = match(line, /^([ \t]+)/);
			const ilen = ind ? length(ind[1]) : 0;
			if (dnsIndent < 0)
				dnsIndent = ilen;
			if (ilen == dnsIndent) {
				const s = substr(line, dnsIndent);
				if ((m = match(s, /^enable:[ \t]*(.*)$/))) {
					dnsOn = (lc(unquoteYaml(m[1])) == 'true');
				} else if ((m = match(s, /^listen:[ \t]*(.*)$/))) {
					const v = unquoteYaml(m[1]);
					const pm = match(v, /:([0-9]+)$/);
					if (pm) {
						const p = int(pm[1]);
						if (p >= 1 && p <= 65535)
							dnsPort = p;
					}
				} else if ((m = match(s, /^enhanced-mode:[ \t]*(.*)$/))) {
					enhancedMode = lc(unquoteYaml(m[1]));
				} else if ((m = match(s, /^fake-ip-range:[ \t]*(.*)$/))) {
					rawFakeIp4 = unquoteYaml(m[1]);
				} else if ((m = match(s, /^fake-ip-range6:[ \t]*(.*)$/))) {
					rawFakeIp6 = unquoteYaml(m[1]);
				}
			}
			continue;
		}
		if ((m = match(line, /^rules:[ \t]*(.*)$/))) {
			const rest = trim(replace(m[1], /(^|[ \t]+)#.*$/, ''));
			if (rest == '' || match(rest, /^&[^ \t#]+$/)) {
				inRules = true;
			} else if (match(rest, /^\[/)) {
				const fm = match(rest, /["']?MATCH[ \t]*,[ \t]*([^"',\]]+)["']?[ \t]*[,\]]/i);
				if (fm && matchTarget == '') {
					const t = trim(fm[1]);
					if (t != '' && index([ 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE' ], uc(t)) < 0)
						matchTarget = t;
				}
			}
			continue;
		}
		if (inRules && !match(line, /^[ \t]*(#.*)?$/)) {
			if ((m = match(line, /^[ \t]*-[ \t]+(.*)$/)) && matchTarget == '') {
				const t = extractMatchTarget(m[1]);
				if (t != '')
					matchTarget = t;
			}
			continue;
		}
		if ((m = match(line, /^proxy-groups:[ \t]*(.*)$/))) {
			const rest = trim(replace(m[1], /(^|[ \t]+)#.*$/, ''));
			if (rest == '' || match(rest, /^&[^ \t#]+$/))
				inGroups = true;
			else if (firstGroupName == '' && (m = match(rest, /name:[ \t]*["']?([^"',}\]]+)["']?/)))
				firstGroupName = trim(m[1]);
			continue;
		}
		if (inGroups && !match(line, /^[ \t]*(#.*)?$/)) {
			if (firstGroupName == '' && (m = match(line, /^[ \t]*(-[ \t]+)?name:[ \t]*(.*)$/))) {
				const nm = unquoteYaml(m[2]);
				if (nm != '')
					firstGroupName = nm;
			}
			continue;
		}
		if ((m = match(line, /^proxies:[ \t]*(.*)$/))) {
			const rest = trim(replace(m[1], /(^|[ \t]+)#.*$/, ''));
			if (rest == '' || match(rest, /^&[^ \t#]+$/))
				inProxies = true;
			else if (firstProxyName == '' && (m = match(rest, /name:[ \t]*["']?([^"',}\]]+)["']?/)))
				firstProxyName = trim(m[1]);
			continue;
		}
		if (inProxies && !match(line, /^[ \t]*(#.*)?$/)) {
			if (firstProxyName == '' && (m = match(line, /^[ \t]*(-[ \t]+)?name:[ \t]*(.*)$/))) {
				const nm = unquoteYaml(m[2]);
				if (nm != '')
					firstProxyName = nm;
			}
			continue;
		}
	}

	let proxyMode = 'tun';
	if (tproxyPort >= 1 && tproxyPort <= 65535 && !(hasTun && !tunOff)) {
		proxyMode = 'tproxy';
	} else {
		tproxyPort = 0;
	}

	if (!dnsOn)
		dnsPort = 0;

	let fakeIp4 = '';
	let fakeIp6 = '';
	if (dnsOn && enhancedMode == 'fake-ip') {
		fakeIp4 = maskCidr4(rawFakeIp4 != '' ? rawFakeIp4 : '198.18.0.1/16');
		if (fakeIp4 == '')
			fakeIp4 = '198.18.0.0/16';
		if (rawFakeIp6 != '' && index(rawFakeIp6, ':') >= 0) {
			const fm = match(rawFakeIp6, /^([0-9a-fA-F:]+)\/([0-9]+)$/);
			if (fm && int(fm[2]) >= 1 && int(fm[2]) <= 128)
				fakeIp6 = rawFakeIp6;
		}
	}

	const proxyTarget = matchTarget || firstGroupName || firstProxyName || '';

	return { proxyMode, tproxyPort, yamlIpv6, dnsPort, fakeIp4, fakeIp6, proxyTarget };
}

function parseClientSets(uci, opts) {
	const macs = [];
	const ip4s = [];
	const ip6s = [];
	for (let opt in opts) {
		for (let raw in splitTokens(uci.get('mimogate', 'config', opt))) {
			const item = lc(raw);
			const v4 = parseIp4Cidr(item);
			const v6 = v4 == null ? parseIp6Cidr(item) : null;
			if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				push(macs, item);
			else if (v4 != null)
				push(ip4s, v4);
			else if (v6 != null)
				push(ip6s, v6);
		}
	}
	return { macs: unique(macs), ip4s: unique(ip4s), ip6s: unique(ip6s) };
}

function cmdPrepare(src, dst) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read configuration file: ' + src);

	const info = inspectFields(src);
	const uci = cursor();
	const inboundMode = lc(trim('' + (getenv('INBOUND_MODE') ?? uci.get('mimogate', 'config', 'inbound_mode') ?? 'tproxy')));
	if (inboundMode != 'tproxy' && inboundMode != 'tun')
		fail('Inbound mode must be "tproxy" or "tun".');

	const tproxyPort = 7893;
	if (inboundMode == 'tproxy' && info.dnsPort == tproxyPort)
		fail('TProxy listen port cannot conflict with DNS listen port (' + tproxyPort + ').');

	const gcl = parseClientSets(uci, [ 'global_clients' ]);
	const gCidrs = [ ...gcl.ip4s, ...gcl.ip6s ];
	const injectedRules = [];
	if (length(gCidrs) > 0) {
		if (!length(info.proxyTarget))
			fail('Global proxy clients require a proxy outbound in configuration.');
		for (let c in gCidrs)
			push(injectedRules, 'SRC-IP-CIDR,' + c + ',' + info.proxyTarget);
	}
	const wantRules = length(injectedRules) > 0;

	const out = [ 'x-mimogate-config: &mimogateConfig' ];
	let invalid = false;
	let outSec = '', itemIndent = -1, subIndent = -1, inItem = false, badItem = false, validOutbounds = 0;
	let inRulesSec = false, rulesPending = false, rulesInjected = false;

	const endItem = () => {
		if (inItem && !badItem) validOutbounds++;
		inItem = false; badItem = false; subIndent = -1;
	};
	const flushPendingRules = (indent) => {
		if (!rulesPending)
			return;
		for (let r in injectedRules)
			push(out, '  ' + indent + '- ' + sprintf('%J', r));
		rulesPending = false;
		rulesInjected = true;
	};
	const isBadOutbound = (sec, text) => {
		const s = replace(replace(text, /(^|[ \t]+)#.*$/, ''), /[ \t]+$/, '');
		if (sec == 'proxies') {
			const sm = match(s, /(^|[{, \t]|-[ \t]*)server:[ \t]*["']?([^ \t"',}]*)["']?/);
			return sm != null && index([ '', '192.0.2.1', 'example.com' ], lc(replace(sm[2], /\]+$/, ''))) >= 0;
		}
		const um = match(s, /(^|[{, \t])url:[ \t]*["']?([^ \t"',}]*)["']?/);
		return um != null && (um[2] == '' || match(lc(um[2]), /^https?:\/\/example\.com(\/|$)/) != null);
	};

	const lines = splitLines(raw);
	for (let i = 0; i < length(lines); i++) {
		let line = lines[i];
		if (i == 0)
			line = replace(line, /^\xef\xbb\xbf/, '');
		line = replace(line, /\r$/, '');

		if (match(line, /^(---|\.\.\.|%)/))
			invalid = true;

		const isTopLevel = match(line, /^[^ \t#]/) != null;
		const isSeqStart = match(line, /^-([ \t]|$)/) != null;
		if (isTopLevel) {
			if (!isSeqStart && inRulesSec) {
				flushPendingRules('  ');
				inRulesSec = false;
			}
			if (match(line, /^(tproxy-port|tun):([ \t]|$)/))
				fail('TProxy and TUN settings are managed on the Proxy settings page. Remove tproxy-port and tun from the YAML configuration.');
			if (match(line, /^log-level:([ \t]|$)/))
				fail('Log settings are managed on the Status & logs page. Remove log-level from the YAML configuration.');
			if (match(line, /^(external-controller(-tls)?|external-ui(-url)?|secret):([ \t]|$)/))
				fail('Dashboard settings are managed on the Proxy settings page. Remove external-controller, external-ui, and secret from the YAML configuration.');
			if (match(line, /^routing-mark:([ \t]|$)/))
				fail('routing-mark is managed automatically by MimoGate. Remove it from the YAML configuration.');
		}

		let m;
		if (wantRules && !rulesInjected && (m = match(line, /^rules:[ \t]*(.*)$/))) {
			endItem(); outSec = ''; itemIndent = -1;
			const rest = trim(replace(m[1], /(^|[ \t]+)#.*$/, ''));
			let fm;
			if (rest == '[]' || rest == 'null' || rest == '~' || match(rest, /^\[[ \t]*\]$/)) {
				push(out, '  rules:');
				for (let r in injectedRules)
					push(out, '    - ' + sprintf('%J', r));
				rulesInjected = true;
				continue;
			} else if ((fm = match(rest, /^\[(.*)\]$/))) {
				const prep = join(', ', map(injectedRules, r => sprintf('%J', r)));
				push(out, '  rules: [ ' + prep + ', ' + trim(fm[1]) + ' ]');
				rulesInjected = true;
				continue;
			} else {
				inRulesSec = true;
				rulesPending = true;
				push(out, '  ' + line);
				continue;
			}
		}

		if (inRulesSec && rulesPending && (m = match(line, /^([ \t]*)-[ \t]/))) {
			flushPendingRules(m[1]);
			push(out, '  ' + line);
			continue;
		}

		if (!match(line, /^[ \t]*(#.*)?$/)) {
			if (!(outSec == 'proxies' && isSeqStart) && isTopLevel) {
				endItem(); outSec = ''; itemIndent = -1;
				if ((m = match(line, /^(proxies|proxy-providers):[ \t]*(.*)$/))) {
					const rest = trim(replace(m[2], /(^|[ \t]+)#.*$/, ''));
					if (rest == '' || match(rest, /^&[^ \t#]+$/))
						outSec = m[1];
					else if (!match(rest, /^(\[[ \t]*\]|\{[ \t]*\}|null|~)$/) && !isBadOutbound(m[1], rest))
						validOutbounds++;
				}
			} else if (outSec != '') {
				const ind = match(line, /^([ \t]*)/);
				const ilen = ind ? length(ind[1]) : 0;
				const trimmed = substr(line, ilen);
				if (outSec == 'proxies' ? (match(trimmed, /^-[ \t]*(.*)$/) && (itemIndent < 0 || ilen == itemIndent)) : (itemIndent < 0 || ilen == itemIndent)) {
					endItem(); itemIndent = ilen; inItem = true;
				} else if (outSec == 'proxy-providers' && inItem && (subIndent < 0 || ilen < subIndent)) {
					subIndent = ilen;
				}
				if (inItem && (outSec == 'proxies' || ilen == itemIndent || ilen == subIndent) && isBadOutbound(outSec, trimmed))
					badItem = true;
			}
		}

		push(out, '  ' + line);
	}
	endItem();
	if (inRulesSec)
		flushPendingRules('  ');

	if (invalid)
		fail('Use a single YAML document.');
	if (!validOutbounds)
		fail('No valid proxy nodes or providers configured. Replace the template placeholder with a real server or subscription URL.');

	const tunDev = getenv('TUN_DEVICE') || 'mimogate0';
	const coreMark = int(getenv('CORE_MARK') || '536870912');
	const panelEnabled = (getenv('PANEL_ENABLED') ?? uci.get('mimogate', 'config', 'panel_enabled')) == '1';
	const rawPort = int(getenv('PANEL_PORT') ?? uci.get('mimogate', 'config', 'panel_port') ?? '9090');
	const panelPort = (rawPort >= 1 && rawPort <= 65535) ? rawPort : 9090;
	const panelSecret = getenv('PANEL_SECRET') ?? uci.get('mimogate', 'config', 'panel_secret') ?? '';
	const panelUrl = getenv('PANEL_URL') || DEFAULT_PANEL_URL;
	let logLevel = lc(trim('' + (getenv('LOG_LEVEL') ?? uci.get('mimogate', 'config', 'log_level') ?? '')));
	if (index([ 'error', 'warning', 'info', 'debug' ], logLevel) < 0)
		logLevel = 'warning';

	push(out, '<<: *mimogateConfig', 'routing-mark: ' + coreMark, 'log-level: ' + logLevel);

	if (panelEnabled) {
		push(out,
			'external-controller: "0.0.0.0:' + panelPort + '"',
			'secret: ' + sprintf('%J', panelSecret),
			'external-ui: "ui"',
			'external-ui-url: ' + sprintf('%J', panelUrl)
		);
	} else {
		push(out,
			'external-controller: ""',
			'external-controller-tls: ""'
		);
	}

	if (inboundMode == 'tproxy') {
		push(out,
			'tproxy-port: ' + tproxyPort,
			'allow-lan: true',
			'bind-address: "*"',
			'tun:',
			'  enable: false'
		);
	} else {
		push(out,
			'tproxy-port: 0',
			'tun:',
			'  enable: true',
			'  device: ' + tunDev,
			'  stack: system',
			'  gso: true',
			'  gso-max-size: 65536',
			'  auto-route: false',
			'  auto-redirect: false',
			'  auto-detect-interface: true',
			'  dns-hijack:',
			'    - any:53',
			'    - tcp://any:53'
		);
	}

	if (wantRules && !rulesInjected) {
		push(out, 'rules:');
		for (let r in injectedRules)
			push(out, '  - ' + sprintf('%J', r));
	}

	const content = join('\n', out) + '\n';
	if (fs.writefile(dst, content) != length(content))
		fail('Could not write runtime configuration.');
}

function emitAclDispatch(lines, aclMode, acl, gcl, targetChain, directMarkExpr) {
	const retDirect = directMarkExpr ? (directMarkExpr + ' return') : 'return';
	if (aclMode == 'bypass') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac ' + retDirect);
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 ' + retDirect);
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 ' + retDirect);
		push(lines, '\t\tgoto ' + targetChain);
	} else if (aclMode == 'proxy') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac goto ' + targetChain);
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 goto ' + targetChain);
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 goto ' + targetChain);
		if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto ' + targetChain);
		if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto ' + targetChain);
		if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto ' + targetChain);
		if (directMarkExpr) push(lines, '\t\t' + directMarkExpr);
	} else {
		push(lines, '\t\tgoto ' + targetChain);
	}
}

function cmdFirewall(src, dst) {
	const info = inspectFields(src);
	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'mimogate0';
	const tunMark = getenv('TUN_MARK') || '0x40000000';
	const coreMark = getenv('CORE_MARK') || '0x20000000';
	const ctDirectMark = getenv('CT_DIRECT_MARK') || '0x02000000';
	const ctProxyMark = getenv('CT_PROXY_MARK') || '0x04000000';
	const ctDirectSet = 'ct mark set ct mark | ' + ctDirectMark;
	const ctProxySet = 'ct mark set ct mark | ' + ctProxyMark;

	// Ports (single ports or start-end ranges)
	const rawPorts = uci.get('mimogate', 'config', 'ports') || trim(fs.readfile(DEFAULT_PORTS_FILE) || '');
	const portList = unique(filter(map(splitTokens(rawPorts), p => parsePortRange(p, '-', false)), p => p != null));
	if (!length(portList))
		fail('No valid proxy ports configured.');

	// LAN interfaces
	const bus = connect();
	let rawIfaces = splitTokens(uci.get('mimogate', 'config', 'listen_interfaces'));
	if (!length(rawIfaces)) {
		const lan = bus?.call('network.interface.lan', 'status');
		if (lan?.l3_device)
			rawIfaces = [ lan.l3_device ];
	}
	const lanDevs = unique(filter(rawIfaces, dev =>
		dev != 'lo' && dev != tunDev && dev != 'singgate0' && match(dev, /^[a-zA-Z0-9_.:@-]+$/) != null
	));
	if (!length(lanDevs))
		fail('No valid LAN listen interface found.');
	const lanDevExpr = join(', ', map(lanDevs, d => '"' + d + '"'));

	// Unselected LAN/VLAN interfaces (only needed in Fake-IP mode to keep DNS direct)
	const unselectedDevs = [];
	if (info.fakeIp4 != '' || info.fakeIp6 != '') {
		const lanLookup = {};
		for (let d in lanDevs)
			lanLookup[d] = true;
		const dump = bus?.call('network.interface', 'dump');
		if (type(dump?.interface) == 'array') {
			for (let iface in dump.interface) {
				const name = iface?.interface || '';
				if (name == '' || name == 'loopback' || match(lc(name), /^wan/))
					continue;
				let isWan = false;
				if (type(iface?.route) == 'array') {
					for (let r in iface.route) {
						if (r?.mask == 0) {
							isWan = true;
							break;
						}
					}
				}
				if (isWan)
					continue;
				const dev = iface?.l3_device || '';
				if (dev == '' || dev == 'lo' || dev == tunDev || dev == 'singgate0' || !match(dev, /^[a-zA-Z0-9_.:@-]+$/))
					continue;
				if (lanLookup[dev])
					continue;
				lanLookup[dev] = true;
				push(unselectedDevs, dev);
			}
		}
	}
	const unselectedExpr = join(', ', map(unselectedDevs, d => '"' + d + '"'));

	// ACL & global proxy clients
	let aclMode = uci.get('mimogate', 'config', 'acl_mode') || 'all';
	if (aclMode != 'bypass' && aclMode != 'proxy')
		aclMode = 'all';

	const acl = aclMode != 'all' ? parseClientSets(uci, [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ]) : { macs: [], ip4s: [], ip6s: [] };
	const gcl = parseClientSets(uci, [ 'global_clients' ]);

	// IPv6 & QUIC policy
	const ipv6Support = uci.get('mimogate', 'config', 'ipv6_support') != '0';
	const quicReject = uci.get('mimogate', 'config', 'quic_reject') != '0';
	let ipv6Bypass = '';
	let ipv6Reject = '';
	let ipv6Enable = 0;
	if (!ipv6Support) {
		ipv6Reject = 'meta nfproto ipv6 reject';
	} else if (info.yamlIpv6 == 1) {
		ipv6Enable = 1;
	} else {
		ipv6Bypass = 'meta nfproto ipv6 ' + ctDirectSet + ' return';
	}

	const rawDnsmasqPort = uci.get_first('dhcp', 'dnsmasq', 'port');
	const dnsmasqPort = (rawDnsmasqPort == null || rawDnsmasqPort == '') ? 53 : (match(rawDnsmasqPort, /^[0-9]+$/) ? int(rawDnsmasqPort) : 0);

	const rawDirectDns = uci.get('mimogate', 'config', 'direct_dns') || '';
	const directDns = validIpv4(rawDirectDns) ? rawDirectDns : DEFAULT_DIRECT_DNS;

	const ip4LocalGuard = info.fakeIp4 ? ('ip daddr != ' + info.fakeIp4 + ' ') : '';
	const ip6LocalGuard = info.fakeIp6 ? ('ip6 daddr != ' + info.fakeIp6 + ' ') : '';

	const emitBypassChain = (target, name, terminal, isLan) => {
		const doChain = name + '_do';
		push(target, '\tchain ' + name + ' {');
		if (ipv6Bypass)
			push(target, '\t\t' + ipv6Bypass);
		push(target,
			'\t\tfib daddr type { local, broadcast, multicast, anycast } ' + ctDirectSet + ' return',
			'\t\t' + ip4LocalGuard + 'ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } ' + ctDirectSet + ' return',
			'\t\t' + ip6LocalGuard + 'ip6 daddr { ::/128, ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 } ' + ctDirectSet + ' return'
		);
		if (isLan) {
			if (length(gcl.macs)) push(target, '\t\tether saddr @global_mac goto ' + doChain);
			if (length(gcl.ip4s)) push(target, '\t\tip saddr @global_ip4 goto ' + doChain);
			if (length(gcl.ip6s)) push(target, '\t\tip6 saddr @global_ip6 goto ' + doChain);
		}
		push(target,
			'\t\tip daddr @cn4 ' + ctDirectSet + ' return',
			'\t\tip6 daddr @cn6 ' + ctDirectSet + ' return',
			'\t\tgoto ' + doChain,
			'\t}',
			'\tchain ' + doChain + ' {'
		);
		if (ipv6Reject)
			push(target, '\t\t' + ipv6Reject);
		if (quicReject)
			push(target, '\t\tudp dport { 80, 443 } reject');
		push(target, '\t\t' + ctProxySet, '\t\t' + terminal, '\t}');
	};

	const lines = [
		'table inet mimogate {',
		'\tset ports { type inet_service; flags interval; auto-merge; elements = { ' + join(', ', portList) + ' }; }',
		'\tset cn4 { type ipv4_addr; flags interval; auto-merge; }',
		'\tset cn6 { type ipv6_addr; flags interval; auto-merge; }'
	];
	const addSet = (name, typeDef, elems) => {
		if (length(elems))
			push(lines, '\tset ' + name + ' { ' + typeDef + '; elements = { ' + join(', ', elems) + ' }; }');
	};
	const v4Def = 'type ipv4_addr; flags interval; auto-merge';
	const v6Def = 'type ipv6_addr; flags interval; auto-merge';
	addSet('acl_mac', 'type ether_addr', acl.macs);
	addSet('acl_ip4', v4Def, acl.ip4s);
	addSet('acl_ip6', v6Def, acl.ip6s);
	addSet('global_mac', 'type ether_addr', gcl.macs);
	addSet('global_ip4', v4Def, gcl.ip4s);
	addSet('global_ip6', v6Def, gcl.ip6s);

	if (info.proxyMode == 'tproxy') {
		push(lines,
			'\tchain tproxy_do {',
			'\t\tmeta mark set meta mark | ' + tunMark,
			'\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to :' + info.tproxyPort + ' accept',
			'\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :' + info.tproxyPort + ' accept'
		);
		if (ipv6Enable) {
			push(lines,
				'\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to :' + info.tproxyPort + ' accept',
				'\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :' + info.tproxyPort + ' accept'
			);
		}
		push(lines, '\t}');
		emitBypassChain(lines, 'bypass', 'goto tproxy_do', true);
		emitBypassChain(lines, 'bypass_out', 'meta mark set meta mark | ' + tunMark, false);
	} else {
		emitBypassChain(lines, 'bypass', 'meta mark set meta mark | ' + tunMark, true);
	}

	push(lines,
		'\tchain lan_proxy {',
		'\t\tudp dport { 67, 68, 546, 547 } ' + ctDirectSet + ' return'
	);
	if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto bypass');
	if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto bypass');
	if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto bypass');
	if (info.fakeIp4) push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto bypass');
	if (info.fakeIp6) push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto bypass');
	push(lines,
		'\t\tth dport @ports goto bypass',
		'\t\t' + ctDirectSet,
		'\t}',
		'\tchain prerouting {',
		'\t\ttype filter hook prerouting priority -90; policy accept;'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tiifname "lo" meta mark & ' + tunMark + ' != 0 meta l4proto { tcp, udp } goto tproxy_do');
	push(lines,
		'\t\tct status dnat return',
		'\t\tiifname != { ' + lanDevExpr + ' } return',
		'\t\tmeta l4proto != { tcp, udp } return',
		'\t\tct direction reply return',
		'\t\tct mark & ' + ctDirectMark + ' != 0 return'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 goto tproxy_do');
	else
		push(lines, '\t\tct mark & ' + ctProxyMark + ' != 0 meta mark set meta mark | ' + tunMark + ' return');
	emitAclDispatch(lines, aclMode, acl, gcl, 'lan_proxy', ctDirectSet);
	push(lines, '\t}');

	if (info.dnsPort >= 1 && dnsmasqPort >= 1 && dnsmasqPort <= 65535) {
		push(lines,
			'\tchain dns_hijack_do {',
			'\t\tmeta nfproto { ipv4, ipv6 } udp dport 53 redirect to :' + dnsmasqPort,
			'\t\tmeta nfproto { ipv4, ipv6 } tcp dport 53 redirect to :' + dnsmasqPort,
			'\t}',
			'\tchain dns_hijack {',
			'\t\ttype nat hook prerouting priority dstnat; policy accept;',
			'\t\tiifname != { ' + lanDevExpr + ' } return',
			'\t\tfib daddr type local return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		emitAclDispatch(lines, aclMode, acl, gcl, 'dns_hijack_do', null);
		push(lines, '\t}');
	}

	const hasAclDns4 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(acl.macs) > 0 || length(acl.ip4s) > 0));
	const hasAclDns6 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(acl.macs) > 0 || length(acl.ip6s) > 0));

	if (hasAclDns4 || length(unselectedDevs) > 0) {
		push(lines,
			'\tchain dns_bypass {',
			'\t\ttype nat hook prerouting priority dstnat - 5; policy accept;',
			'\t\tmeta nfproto != ipv4 return',
			'\t\tfib daddr type != local return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		if (length(unselectedDevs) > 0)
			push(lines, '\t\tiifname { ' + unselectedExpr + ' } dnat ip to ' + directDns);
		if (hasAclDns4) {
			push(lines, '\t\tiifname != { ' + lanDevExpr + ' } return');
			if (aclMode == 'bypass') {
				if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac dnat ip to ' + directDns);
				if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 dnat ip to ' + directDns);
			} else {
				if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac return');
				if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 return');
				if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac return');
				if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 return');
				push(lines, '\t\tdnat ip to ' + directDns);
			}
		}
		push(lines, '\t}');
	}

	if (hasAclDns6 || length(unselectedDevs) > 0) {
		push(lines,
			'\tchain dns_bypass6 {',
			'\t\ttype filter hook input priority filter - 5; policy accept;',
			'\t\tmeta nfproto != ipv6 return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		if (length(unselectedDevs) > 0)
			push(lines, '\t\tiifname { ' + unselectedExpr + ' } reject');
		if (hasAclDns6) {
			push(lines, '\t\tiifname != { ' + lanDevExpr + ' } return');
			if (aclMode == 'bypass') {
				if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac reject');
				if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 reject');
			} else {
				if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac return');
				if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 return');
				if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac return');
				if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 return');
				push(lines, '\t\treject');
			}
		}
		push(lines, '\t}');
	}

	const outChain = (info.proxyMode == 'tproxy') ? 'bypass_out' : 'bypass';
	push(lines,
		'\tchain output {',
		'\t\ttype route hook output priority mangle; policy accept;',
		'\t\tmeta mark & ' + coreMark + ' != 0 return',
		'\t\tmeta l4proto != { tcp, udp } return',
		'\t\tct direction reply return',
		'\t\tct mark & ' + ctDirectMark + ' != 0 return',
		'\t\tct mark & ' + ctProxyMark + ' != 0 meta mark set meta mark | ' + tunMark + ' return'
	);
	if (info.fakeIp4 || info.fakeIp6) {
		push(lines, '\t\tudp dport { 67, 547 } ' + ctDirectSet + ' return');
		if (info.fakeIp4)
			push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto ' + outChain);
		if (info.fakeIp6)
			push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto ' + outChain);
		push(lines,
			'\t\tudp dport 123 ' + ctDirectSet + ' return',
			'\t\tth dport @ports goto ' + outChain
		);
	} else {
		push(lines,
			'\t\tudp dport { 67, 123, 547 } ' + ctDirectSet + ' return',
			'\t\tth dport @ports goto ' + outChain
		);
	}
	push(lines, '\t\t' + ctDirectSet, '\t}', '}');

	if (fs.stat(CN_CACHE)?.size)
		push(lines, 'include "' + CN_CACHE + '"');
	else if (fs.stat(CN_DEFAULT)?.size)
		push(lines, 'include "' + CN_DEFAULT + '"');

	const rules = join('\n', lines) + '\n';
	if (fs.writefile(dst, rules) != length(rules))
		fail('Could not write nftables rules.');

	print(sprintf("PROXY_MODE='%s'\nIPV6_ENABLE=%d\nDNS_PORT=%d\n",
		info.proxyMode, ipv6Enable, info.dnsPort));
}

function cmdBuildCnNft(src, dst) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read mainland China address list.');

	const v4 = [];
	const v6 = [];
	for (let line in splitLines(raw)) {
		const item = replace(line, /\r$/, '');
		if (item == '')
			continue;
		if (validIpOrCidr4(item) && index(item, '/') >= 0)
			push(v4, item);
		else if (validIpOrCidr6(item) && index(item, '/') >= 0)
			push(v6, item);
		else
			fail('Invalid CIDR entry in mainland China address list.');
	}
	if (!length(v4) || !length(v6))
		fail('Mainland China address list is missing IPv4 or IPv6 ranges.');

	const lines = [
		'table inet mimogate {',
		'\tset cn4 {',
		'\t\ttype ipv4_addr',
		'\t\tflags interval',
		'\t\tauto-merge',
		'\t\telements = {'
	];
	for (let i = 0; i < length(v4); i++)
		push(lines, '\t\t\t' + v4[i] + (i + 1 < length(v4) ? ',' : ''));
	push(lines, '\t\t}', '\t}', '\tset cn6 {', '\t\ttype ipv6_addr', '\t\tflags interval', '\t\tauto-merge', '\t\telements = {');
	for (let i = 0; i < length(v6); i++)
		push(lines, '\t\t\t' + v6[i] + (i + 1 < length(v6) ? ',' : ''));
	push(lines, '\t\t}', '\t}', '}', '');

	const content = join('\n', lines);
	if (fs.writefile(dst, content) != length(content))
		fail('Could not write cn.nft.');
}

const cmd = ARGV[0];
if (cmd == 'prepare' && length(ARGV) == 3)
	cmdPrepare(ARGV[1], ARGV[2]);
else if (cmd == 'firewall' && length(ARGV) == 3)
	cmdFirewall(ARGV[1], ARGV[2]);
else if (cmd == 'build-cn-nft' && length(ARGV) == 3)
	cmdBuildCnNft(ARGV[1], ARGV[2]);
else
	fail('Usage: config-helper.uc <prepare src dst | firewall src dst | build-cn-nft src dst>');
