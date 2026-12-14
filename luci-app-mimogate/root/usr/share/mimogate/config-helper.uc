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
		if (!match(p, /^[0-9]+$/) || int(p) > 255)
			return false;
	}
	return true;
}

function validIpOrCidr4(s) {
	if (type(s) != 'string')
		return false;
	const m = match(s, /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(\/([0-9]+))?$/);
	if (!m || !validIpv4(m[1]))
		return false;
	if (m[3] != null && m[3] != '') {
		const prefix = int(m[3]);
		if (prefix < 0 || prefix > 32)
			return false;
	}
	return true;
}

function validIpOrCidr6(s) {
	if (type(s) != 'string' || index(s, ':') < 0)
		return false;
	const m = match(s, /^([0-9a-fA-F:]+)(\/([0-9]+))?$/);
	if (!m)
		return false;
	if (m[3] != null && m[3] != '') {
		const prefix = int(m[3]);
		if (prefix < 0 || prefix > 128)
			return false;
	}
	return true;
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

	let seenWrap = false;
	let wrapped = false;
	let inTun = false;
	let tunIndent = -1;
	let inDns = false;
	let dnsIndent = -1;

	const lines = splitLines(raw);
	for (let i = 0; i < length(lines); i++) {
		let line = lines[i];
		if (i == 0)
			line = replace(line, /^\xef\xbb\xbf/, '');
		line = replace(line, /\r$/, '');

		if (match(line, /^x-mimogate-config:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			seenWrap = true;
			wrapped = true;
			continue;
		}
		if (wrapped && match(line, /^[^ \t#]/)) {
			wrapped = false;
			inTun = false;
			inDns = false;
			continue;
		}
		if (seenWrap && !wrapped)
			continue;
		if (wrapped && substr(line, 0, 2) == '  ')
			line = substr(line, 2);

		if (match(line, /^[^ \t#]/)) {
			inTun = false;
			inDns = false;
		}

		let m;
		if ((m = match(line, /^ipv6:[ \t]*(.*)$/))) {
			if (lc(unquoteYaml(m[1])) == 'true')
				yamlIpv6 = 1;
			continue;
		}
		if ((m = match(line, /^tproxy-port:[ \t]*(.*)$/))) {
			const v = unquoteYaml(m[1]);
			if (match(v, /^[0-9]+$/)) {
				const p = int(v);
				if (p >= 1 && p <= 65535)
					tproxyPort = p;
			}
			continue;
		}
		if (match(line, /^tun:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			hasTun = true;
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
					if (lc(unquoteYaml(m[1])) == 'false')
						tunOff = true;
				}
			}
			continue;
		}
		if (match(line, /^dns:[ \t]*(&[^ \t#]+[ \t]*)?(#.*)?$/)) {
			inDns = true;
			dnsIndent = -1;
			continue;
		}
		if (!inDns || match(line, /^[ \t]*(#.*)?$/))
			continue;

		const ind = match(line, /^([ \t]+)/);
		const ilen = ind ? length(ind[1]) : 0;
		if (dnsIndent < 0)
			dnsIndent = ilen;
		if (ilen != dnsIndent)
			continue;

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

	return { proxyMode, tproxyPort, yamlIpv6, dnsPort, fakeIp4, fakeIp6 };
}

function cmdPrepare(src, dst) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read configuration file: ' + src);

	const out = [ 'x-mimogate-config: &mimogateConfig' ];
	let invalid = false;
	let tunCount = 0;
	let inTun = false;
	let tunIndent = -1;
	let tunOff = false;
	let tproxyPort = 0;
	let outSec = '', itemIndent = -1, subIndent = -1, inItem = false, badItem = false, validOutbounds = 0;
	const endItem = () => {
		if (inItem && !badItem) validOutbounds++;
		inItem = false; badItem = false; subIndent = -1;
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
		if (match(line, /^[^ \t#]/))
			inTun = false;

		let m;
		if ((m = match(line, /^tproxy-port:[ \t]*(.*)$/))) {
			const v = unquoteYaml(m[1]);
			if (match(v, /^[0-9]+$/)) {
				const p = int(v);
				if (p >= 1 && p <= 65535)
					tproxyPort = p;
			}
		}

		if (match(line, /^tun:[ \t]*(#.*)?$/)) {
			endItem(); outSec = ''; itemIndent = -1;
			tunCount++;
			inTun = true;
			tunIndent = -1;
			push(out, '  tun: &mimogateTun');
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
					if (lc(unquoteYaml(m[1])) == 'false')
						tunOff = true;
				}
			}
		} else if (!match(line, /^[ \t]*(#.*)?$/)) {
			if (!(outSec == 'proxies' && match(line, /^-([ \t]|$)/)) && match(line, /^[^ \t#]/)) {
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

	const tunActive = (tunCount == 1 && !tunOff);
	const tproxyActive = (tproxyPort >= 1 && tproxyPort <= 65535);
	if (invalid || tunCount > 1 || (tunActive && tproxyActive) || (!tunActive && !tproxyActive))
		fail('Use a single YAML document with either a top-level tun section or tproxy-port (not both).');
	if (!validOutbounds)
		fail('No valid proxy nodes or providers configured. Replace the template placeholder with a real server or subscription URL.');

	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'mimogate0';
	const coreMark = int(getenv('CORE_MARK') || '536870912');
	const panelEnabled = (getenv('PANEL_ENABLED') ?? uci.get('mimogate', 'config', 'panel_enabled')) == '1';
	const rawPort = int(getenv('PANEL_PORT') ?? uci.get('mimogate', 'config', 'panel_port') ?? '9090');
	const panelPort = (rawPort >= 1 && rawPort <= 65535) ? rawPort : 9090;
	const panelSecret = getenv('PANEL_SECRET') ?? uci.get('mimogate', 'config', 'panel_secret') ?? '';
	const panelUrl = getenv('PANEL_URL') || DEFAULT_PANEL_URL;

	push(out, '<<: *mimogateConfig', 'routing-mark: ' + coreMark);

	if (panelEnabled) {
		let escapedSecret = replace(panelSecret, /\\/g, '\\\\');
		escapedSecret = replace(escapedSecret, /"/g, '\\"');
		push(out,
			'external-controller: "0.0.0.0:' + panelPort + '"',
			'secret: "' + escapedSecret + '"',
			'external-ui: "ui"',
			'external-ui-url: "' + panelUrl + '"'
		);
	} else {
		push(out,
			'external-controller: ""',
			'external-controller-tls: ""'
		);
	}

	if (tproxyActive) {
		push(out,
			'allow-lan: true',
			'bind-address: "*"',
			'tun:',
			'  enable: false'
		);
	} else {
		push(out,
			'tun:',
			'  <<: *mimogateTun',
			'  enable: true',
			'  device: ' + tunDev,
			'  auto-route: false',
			'  auto-redirect: false'
		);
	}

	const content = join('\n', out) + '\n';
	if (fs.writefile(dst, content) != length(content))
		fail('Could not write runtime configuration.');
}

function cmdInspect(src) {
	const info = inspectFields(src);
	const uci = cursor();
	const ipv6Support = uci.get('mimogate', 'config', 'ipv6_support') != '0';
	const ipv6Enable = (ipv6Support && info.yamlIpv6 == 1) ? 1 : 0;

	print(sprintf("PROXY_MODE='%s'\nIPV6_ENABLE=%d\nDNS_PORT=%d\n",
		info.proxyMode, ipv6Enable, info.dnsPort));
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

function emitAclDispatch(lines, aclMode, hasMac, hasIp4, hasIp6, targetChain) {
	if (aclMode == 'bypass') {
		if (hasMac) push(lines, '\t\tether saddr @acl_mac return');
		if (hasIp4) push(lines, '\t\tip saddr @acl_ip4 return');
		if (hasIp6) push(lines, '\t\tip6 saddr @acl_ip6 return');
		push(lines, '\t\tgoto ' + targetChain);
	} else if (aclMode == 'proxy') {
		if (hasMac) push(lines, '\t\tether saddr @acl_mac goto ' + targetChain);
		if (hasIp4) push(lines, '\t\tip saddr @acl_ip4 goto ' + targetChain);
		if (hasIp6) push(lines, '\t\tip6 saddr @acl_ip6 goto ' + targetChain);
	} else {
		push(lines, '\t\tgoto ' + targetChain);
	}
}

function cmdFirewall(src) {
	const info = inspectFields(src);
	const uci = cursor();
	const tunDev = getenv('TUN_DEVICE') || 'mimogate0';
	const tunMark = getenv('TUN_MARK') || '0x40000000';
	const coreMark = getenv('CORE_MARK') || '0x20000000';

	// Ports
	const rawPorts = uci.get('mimogate', 'config', 'ports') || trim(fs.readfile(DEFAULT_PORTS_FILE) || '');
	const portList = unique(filter(map(splitTokens(rawPorts), p => {
		const n = match(p, /^[0-9]+$/) ? int(p) : 0;
		return (n >= 1 && n <= 65535) ? sprintf('%d', n) : null;
	}), p => p != null));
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

	// ACL
	let aclMode = uci.get('mimogate', 'config', 'acl_mode') || 'all';
	if (aclMode != 'bypass' && aclMode != 'proxy')
		aclMode = 'all';

	const aclMacs = [];
	const aclIp4s = [];
	const aclIp6s = [];
	if (aclMode != 'all') {
		for (let opt in [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ]) {
			for (let raw in splitTokens(uci.get('mimogate', 'config', opt))) {
				const item = lc(raw);
				if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
					push(aclMacs, item);
				else if (validIpOrCidr6(item))
					push(aclIp6s, item);
				else if (validIpOrCidr4(item))
					push(aclIp4s, item);
			}
		}
	}
	const macSet = unique(aclMacs);
	const ip4Set = unique(aclIp4s);
	const ip6Set = unique(aclIp6s);

	// IPv6 & QUIC policy
	const ipv6Support = uci.get('mimogate', 'config', 'ipv6_support') != '0';
	const quicReject = uci.get('mimogate', 'config', 'quic_reject') != '0';
	let ipv6Bypass = '';
	let ipv6Reject = '';
	let tproxyHasV6 = false;
	if (!ipv6Support) {
		ipv6Reject = 'meta nfproto ipv6 reject';
	} else if (info.yamlIpv6 == 1) {
		tproxyHasV6 = (info.proxyMode == 'tproxy');
	} else {
		ipv6Bypass = 'meta nfproto ipv6 return';
	}

	const rawDnsmasqPort = uci.get_first('dhcp', 'dnsmasq', 'port');
	const dnsmasqPort = (rawDnsmasqPort == null || rawDnsmasqPort == '') ? 53 : (match(rawDnsmasqPort, /^[0-9]+$/) ? int(rawDnsmasqPort) : 0);

	const rawDirectDns = uci.get('mimogate', 'config', 'direct_dns') || '';
	const directDns = validIpv4(rawDirectDns) ? rawDirectDns : DEFAULT_DIRECT_DNS;

	const ip4LocalGuard = info.fakeIp4 ? ('ip daddr != ' + info.fakeIp4 + ' ') : '';
	const ip6LocalGuard = info.fakeIp6 ? ('ip6 daddr != ' + info.fakeIp6 + ' ') : '';

	const emitBypassChain = (target, name, terminal) => {
		push(target, '\tchain ' + name + ' {');
		if (ipv6Bypass)
			push(target, '\t\t' + ipv6Bypass);
		push(target,
			'\t\tct direction reply return',
			'\t\tfib daddr type { local, broadcast, multicast, anycast } return',
			'\t\t' + ip4LocalGuard + 'ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return',
			'\t\t' + ip6LocalGuard + 'ip6 daddr { ::/128, ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 } return',
			'\t\tip daddr @cn4 counter return',
			'\t\tip6 daddr @cn6 counter return'
		);
		if (ipv6Reject)
			push(target, '\t\t' + ipv6Reject);
		if (quicReject)
			push(target, '\t\tudp dport { 80, 443 } reject');
		push(target, '\t\t' + terminal, '\t}');
	};

	const lines = [
		'table inet mimogate {',
		'\tset ports { type inet_service; elements = { ' + join(', ', portList) + ' }; }',
		'\tset cn4 { type ipv4_addr; flags interval; auto-merge; }',
		'\tset cn6 { type ipv6_addr; flags interval; auto-merge; }'
	];
	if (length(macSet))
		push(lines, '\tset acl_mac { type ether_addr; elements = { ' + join(', ', macSet) + ' }; }');
	if (length(ip4Set))
		push(lines, '\tset acl_ip4 { type ipv4_addr; flags interval; auto-merge; elements = { ' + join(', ', ip4Set) + ' }; }');
	if (length(ip6Set))
		push(lines, '\tset acl_ip6 { type ipv6_addr; flags interval; auto-merge; elements = { ' + join(', ', ip6Set) + ' }; }');

	if (info.proxyMode == 'tproxy') {
		push(lines,
			'\tchain tproxy_do {',
			'\t\tmeta mark set meta mark | ' + tunMark,
			'\t\tmeta nfproto ipv4 meta l4proto tcp tproxy ip to :' + info.tproxyPort + ' accept',
			'\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :' + info.tproxyPort + ' accept'
		);
		if (tproxyHasV6) {
			push(lines,
				'\t\tmeta nfproto ipv6 meta l4proto tcp tproxy ip6 to :' + info.tproxyPort + ' accept',
				'\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :' + info.tproxyPort + ' accept'
			);
		}
		push(lines, '\t}');
		emitBypassChain(lines, 'bypass', 'goto tproxy_do');
		emitBypassChain(lines, 'bypass_out', 'meta mark set meta mark | ' + tunMark);
	} else {
		emitBypassChain(lines, 'bypass', 'meta mark set meta mark | ' + tunMark);
	}

	push(lines, '\tchain lan_proxy {');
	if (info.fakeIp4 || info.fakeIp6) {
		push(lines, '\t\tmeta l4proto != { tcp, udp } return');
		if (info.fakeIp4)
			push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto bypass');
		if (info.fakeIp6)
			push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto bypass');
		push(lines, '\t\tth dport @ports goto bypass');
	} else {
		push(lines, '\t\tmeta l4proto { tcp, udp } th dport @ports goto bypass');
	}
	push(lines,
		'\t}',
		'\tchain prerouting {',
		'\t\ttype filter hook prerouting priority -90; policy accept;'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tiifname "lo" meta mark & ' + tunMark + ' != 0 meta l4proto { tcp, udp } goto tproxy_do');
	push(lines,
		'\t\tct status dnat return',
		'\t\tiifname != { ' + lanDevExpr + ' } return'
	);
	emitAclDispatch(lines, aclMode, length(macSet) > 0, length(ip4Set) > 0, length(ip6Set) > 0, 'lan_proxy');
	push(lines, '\t}');

	if (info.dnsPort >= 1 && dnsmasqPort >= 1 && dnsmasqPort <= 65535) {
		push(lines,
			'\tchain dns_hijack_do {',
			'\t\tmeta nfproto { ipv4, ipv6 } udp dport 53 counter redirect to :' + dnsmasqPort,
			'\t\tmeta nfproto { ipv4, ipv6 } tcp dport 53 counter redirect to :' + dnsmasqPort,
			'\t}',
			'\tchain dns_hijack {',
			'\t\ttype nat hook prerouting priority dstnat; policy accept;',
			'\t\tiifname != { ' + lanDevExpr + ' } return',
			'\t\tfib daddr type local return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return'
		);
		emitAclDispatch(lines, aclMode, length(macSet) > 0, length(ip4Set) > 0, length(ip6Set) > 0, 'dns_hijack_do');
		push(lines, '\t}');
	}

	const hasAclDns4 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(macSet) > 0 || length(ip4Set) > 0));
	const hasAclDns6 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(macSet) > 0 || length(ip6Set) > 0));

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
				if (length(macSet)) push(lines, '\t\tether saddr @acl_mac dnat ip to ' + directDns);
				if (length(ip4Set)) push(lines, '\t\tip saddr @acl_ip4 dnat ip to ' + directDns);
			} else {
				if (length(macSet)) push(lines, '\t\tether saddr @acl_mac return');
				if (length(ip4Set)) push(lines, '\t\tip saddr @acl_ip4 return');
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
				if (length(macSet)) push(lines, '\t\tether saddr @acl_mac reject');
				if (length(ip6Set)) push(lines, '\t\tip6 saddr @acl_ip6 reject');
			} else {
				if (length(macSet)) push(lines, '\t\tether saddr @acl_mac return');
				if (length(ip6Set)) push(lines, '\t\tip6 saddr @acl_ip6 return');
				push(lines, '\t\treject');
			}
		}
		push(lines, '\t}');
	}

	const outChain = (info.proxyMode == 'tproxy') ? 'bypass_out' : 'bypass';
	push(lines,
		'\tchain output {',
		'\t\ttype route hook output priority mangle; policy accept;',
		'\t\tmeta mark & ' + coreMark + ' != 0 return'
	);
	if (info.fakeIp4 || info.fakeIp6) {
		push(lines,
			'\t\tudp dport { 67, 547 } return',
			'\t\tmeta l4proto != { tcp, udp } return'
		);
		if (info.fakeIp4)
			push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto ' + outChain);
		if (info.fakeIp6)
			push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto ' + outChain);
		push(lines,
			'\t\tudp dport 123 return',
			'\t\tth dport @ports goto ' + outChain
		);
	} else {
		push(lines,
			'\t\tudp dport { 67, 123, 547 } return',
			'\t\tmeta l4proto { tcp, udp } th dport @ports goto ' + outChain
		);
	}
	push(lines, '\t}', '}');

	if (fs.stat(CN_CACHE)?.size)
		push(lines, 'include "' + CN_CACHE + '"');
	else if (fs.stat(CN_DEFAULT)?.size)
		push(lines, 'include "' + CN_DEFAULT + '"');

	print(join('\n', lines) + '\n');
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
else if (cmd == 'inspect' && length(ARGV) == 2)
	cmdInspect(ARGV[1]);
else if (cmd == 'firewall' && length(ARGV) == 2)
	cmdFirewall(ARGV[1]);
else if (cmd == 'build-cn-nft' && length(ARGV) == 3)
	cmdBuildCnNft(ARGV[1], ARGV[2]);
else
	fail('Usage: config-helper.uc <prepare src dst | inspect src | firewall src | build-cn-nft src dst>');
