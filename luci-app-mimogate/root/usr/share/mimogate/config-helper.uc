#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const DEFAULT_PORTS_FILE = '/usr/share/mimogate/proxy-ports.default';
const DEFAULT_PANEL_URL = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist-no-fonts.zip';
const DEFAULT_DIRECT_DNS = '223.5.5.5';
const DEFAULT_HEALTH_URL = 'https://www.gstatic.com/generate_204';
const CN_CACHE = '/etc/mimogate/cn.nft';
const CN_DEFAULT = '/usr/share/mimogate/cn.nft';

const RESERVED_NAMES = [ 'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'main-out', 'auto', 'sub-auto' ];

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
	let m;
	if ((m = match(s, /^"([^"]*)"[ \t]*(#.*)?$/)))
		return trim(m[1]);
	if ((m = match(s, /^'([^']*)'[ \t]*(#.*)?$/)))
		return trim(m[1]);
	s = replace(s, /[ \t]+#.*$/, '');
	return trim(s);
}

function nonEmpty(v) {
	return type(v) == 'string' ? length(trim(v)) > 0 : (v != null && v != '');
}

function validIpv4(s) {
	if (type(s) != 'string')
		return false;
	const parts = split(s, '.');
	if (length(parts) != 4)
		return false;
	for (let p in parts) {
		if (!match(p, /^(0|[1-9][0-9]{0,2})$/) || int(p) > 255)
			return false;
	}
	return true;
}

function parseIp4Cidr(s) {
	if (type(s) != 'string')
		return null;
	const m = match(s, /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(\/(0|[1-9][0-9]?))?$/);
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

function expandIp6Key(cidr) {
	const p = split(lc(cidr), '/'), h = split(p[0] ?? '', '::');
	const l = length(h[0] ?? '') ? split(h[0], ':') : [], r = length(h[1] ?? '') ? split(h[1], ':') : [];
	while (length(l) + length(r) < 8) push(l, '0');
	return join(':', map([ ...l, ...r ], g => substr('0000' + g, -4))) + '/' + int(p[1] ?? '128');
}

function parsePortRange(tok, sep, forceRange) {
	const m = match(tok, /^([0-9]+)([:-]([0-9]+))?$/);
	if (!m)
		return null;
	const a = int(m[1]), b = (m[3] != null && m[3] != '') ? int(m[3]) : a;
	if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b)
		return null;
	return { a, b, text: (forceRange || a != b) ? sprintf('%d%s%d', a, sep, b) : sprintf('%d', a) };
}

function parseSeconds(val, minVal, label, field) {
	const raw = trim('' + (val ?? ''));
	if (!length(raw))
		return null;
	const m = match(raw, /^([0-9]+)[sS]?$/);
	if (!m)
		fail((label || 'Node') + ': invalid ' + field + ' "' + raw + '".');
	const n = int(m[1]);
	if (n < minVal)
		fail((label || 'Node') + ': ' + field + ' must be at least ' + minVal + 's.');
	return n;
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

function isPlaceholderHost(val) {
	if (type(val) != 'string')
		return true;
	const host = lc(trim(replace(val, /^\[+|\]+$/g, '')));
	return index([ '', '192.0.2.1', 'example.com' ], host) >= 0;
}

function requireServer(val, label) {
	const s = trim('' + (val ?? ''));
	if (!length(s) || isPlaceholderHost(s))
		fail((label || 'Node') + ': server address is required.');
	return s;
}

function parseNodePort(val, label) {
	const raw = trim('' + (val ?? ''));
	if (!match(raw, /^[0-9]+$/))
		fail((label || 'Node') + ': server port must be between 1 and 65535.');
	const p = int(raw);
	if (p < 1 || p > 65535)
		fail((label || 'Node') + ': server port must be between 1 and 65535.');
	return p;
}

function applyMihomoTransport(ob, node, label) {
	const tr = lc(trim('' + (node.transport ?? '')));
	if (!length(tr) || tr == 'tcp')
		return;
	if (tr == 'ws') {
		ob.network = 'ws';
		const wsOpts = { path: nonEmpty(node.ws_path) ? trim('' + node.ws_path) : '/' };
		if (nonEmpty(node.ws_host))
			wsOpts.headers = { Host: trim('' + node.ws_host) };
		ob['ws-opts'] = wsOpts;
		return;
	}
	if (tr == 'grpc') {
		ob.network = 'grpc';
		const grpcOpts = {};
		if (nonEmpty(node.grpc_service_name))
			grpcOpts['grpc-service-name'] = trim('' + node.grpc_service_name);
		ob['grpc-opts'] = grpcOpts;
		return;
	}
	if (tr == 'httpupgrade') {
		ob.network = 'ws';
		const wsOpts = {
			path: nonEmpty(node.httpupgrade_path) ? trim('' + node.httpupgrade_path) : '/',
			'v2ray-http-upgrade': true
		};
		if (nonEmpty(node.httpupgrade_host))
			wsOpts.headers = { Host: trim('' + node.httpupgrade_host) };
		ob['ws-opts'] = wsOpts;
		return;
	}
	fail(label + ': unsupported transport "' + tr + '".');
}

function applyMihomoTlsFields(ob, node, sniKey, allowUtls) {
	if (nonEmpty(node.tls_sni))
		ob[sniKey] = trim('' + node.tls_sni);
	if (node.tls_insecure == '1')
		ob['skip-cert-verify'] = true;
	if (nonEmpty(node.tls_alpn)) {
		const alpn = splitTokens(node.tls_alpn);
		if (length(alpn))
			ob.alpn = alpn;
	}
	if (allowUtls && node.utls_enabled == '1')
		ob['client-fingerprint'] = trim('' + (node.utls_fingerprint ?? '')) || 'chrome';
}

function compileRawNode(label, rawText) {
	const text = replace(replace('' + (rawText ?? ''), /^\xef\xbb\xbf/, ''), /\r\n/g, '\n');
	const trimmed = trim(text);
	if (!length(trimmed))
		fail(label + ': raw proxy YAML/JSON is required.');

	if (substr(trimmed, 0, 1) == '{') {
		let obj;
		try {
			obj = json(trimmed);
		} catch (e) {
			fail(label + ': invalid raw JSON: ' + e);
		}
		if (type(obj) != 'object' || type(obj.type) != 'string' || !length(trim(obj.type)))
			fail(label + ': raw JSON must be an object with a valid "type" field.');
		const rt = lc(trim(obj.type));
		if (index([ 'direct', 'reject', 'reject-drop', 'pass', 'compatible' ], rt) >= 0)
			fail(label + ': raw proxy type "' + rt + '" cannot be used as a proxy node.');
		if (obj.server != null && isPlaceholderHost(obj.server))
			fail(label + ': replace placeholder server in raw configuration.');
		obj.name = label;
		return { name: label, kind: 'json', data: obj };
	}

	const rawLines = splitLines(text);
	const kept = [];
	let baseIndent = -1;
	let hasType = false;
	let firstDone = false;

	for (let i = 0; i < length(rawLines); i++) {
		let line = rawLines[i];
		if (match(line, /^[ \t]*(#.*)?$/))
			continue;
		if (match(line, /^(---|\.\.\.|%)/))
			fail(label + ': raw proxy YAML must be a single mapping object.');
		if (!firstDone) {
			firstDone = true;
			const dm = match(line, /^([ \t]*)-([ \t]+.*)$/);
			if (dm)
				line = dm[1] + ' ' + dm[2];
		}
		const ind = match(line, /^([ \t]*)/);
		const ilen = ind ? length(ind[1]) : 0;
		if (baseIndent < 0 || ilen < baseIndent)
			baseIndent = ilen;
		push(kept, line);
	}
	if (!length(kept))
		fail(label + ': raw proxy YAML/JSON is required.');

	const normLines = [];
	let skipNameBlock = false;
	for (let line in kept) {
		const s = substr(line, baseIndent);
		const isTop = match(s, /^[^ \t#]/) != null;
		if (isTop) {
			skipNameBlock = false;
			if (match(s, /^name:[ \t]*(.*)$/)) {
				skipNameBlock = true;
				continue;
			}
			let m;
			if ((m = match(s, /^type:[ \t]*(.*)$/))) {
				const rt = lc(unquoteYaml(m[1]));
				if (index([ '', 'direct', 'reject', 'reject-drop', 'pass', 'compatible' ], rt) >= 0)
					fail(label + ': raw proxy type "' + rt + '" cannot be used as a proxy node.');
				hasType = true;
			}
			if ((m = match(s, /^server:[ \t]*(.*)$/))) {
				if (isPlaceholderHost(unquoteYaml(m[1])))
					fail(label + ': replace placeholder server in raw configuration.');
			}
		} else if (skipNameBlock) {
			continue;
		}
		push(normLines, s);
	}
	if (!hasType)
		fail(label + ': raw proxy YAML must include a valid "type" field.');
	return { name: label, kind: 'yaml', lines: normLines };
}

function compileNode(node) {
	if (type(node) != 'object')
		fail('Invalid proxy node definition.');
	const label = trim('' + (node.label ?? ''));
	if (!length(label))
		fail('Node name is required.');
	if (index(RESERVED_NAMES, lc(label)) >= 0)
		fail(label + ': reserved name cannot be used for a proxy node.');

	const t = lc(trim('' + (node.type ?? '')));
	if (!length(t))
		fail(label + ': protocol type is required.');

	if (t == 'raw')
		return compileRawNode(label, node.raw_yaml ?? node.raw_json);

	const server = requireServer(node.server, label);
	const port = parseNodePort(node.server_port, label);

	if (t == 'hysteria2') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = {
			name: label,
			type: 'hysteria2',
			server,
			port,
			password: '' + node.password
		};
		if (nonEmpty(node.server_ports)) {
			const ranges = map(splitTokens(node.server_ports), tok =>
				parsePortRange(tok, '-', false) || fail(label + ': invalid port hopping entry "' + tok + '".'));
			if (length(ranges)) {
				const sorted = sort([ ...ranges ], (x, y) => (x.a - y.a) || (x.b - y.b));
				for (let i = 1; i < length(sorted); i++) {
					if (sorted[i].a <= sorted[i - 1].b)
						fail(label + ': port hopping ranges overlap or contain duplicate ports (' + sorted[i - 1].text + ', ' + sorted[i].text + ').');
				}
				ob.ports = join(',', map(ranges, r => r.text));
				const hopSec = parseSeconds(node.hop_interval, 5, label, 'hop interval');
				if (hopSec != null)
					ob['hop-interval'] = hopSec;
			}
		}
		const up = int(node.up_mbps ?? 0);
		const down = int(node.down_mbps ?? 0);
		if (up > 0) ob.up = sprintf('%d Mbps', up);
		if (down > 0) ob.down = sprintf('%d Mbps', down);
		if (node.obfs_type == 'salamander') {
			if (!nonEmpty(node.obfs_password))
				fail(label + ': obfuscation password is required for Salamander.');
			ob.obfs = 'salamander';
			ob['obfs-password'] = '' + node.obfs_password;
		}
		applyMihomoTlsFields(ob, node, 'sni', false);
		return { name: label, kind: 'json', data: ob };
	}

	const applyTfo = ob => {
		if (node.tcp_fast_open == '1')
			ob.tfo = true;
		return ob;
	};

	if (t == 'vless') {
		const uuid = trim('' + (node.uuid ?? ''));
		if (!length(uuid))
			fail(label + ': UUID is required.');
		const ob = { name: label, type: 'vless', server, port, uuid, udp: true };
		const sec = lc(trim('' + (node.security ?? 'tls'))) || 'tls';
		const tr = lc(trim('' + (node.transport ?? 'tcp'))) || 'tcp';
		if (nonEmpty(node.flow)) {
			const flow = trim('' + node.flow);
			if (sec == 'none' || tr != 'tcp')
				fail(label + ': VLESS flow requires TCP transport with TLS or Reality.');
			ob.flow = flow;
		}
		if (nonEmpty(node.packet_encoding))
			ob['packet-encoding'] = trim('' + node.packet_encoding);
		applyMihomoTransport(ob, node, label);

		if (sec == 'reality') {
			const pk = trim('' + (node.reality_public_key ?? ''));
			if (!length(pk))
				fail(label + ': Reality public key is required.');
			ob.tls = true;
			if (nonEmpty(node.tls_sni))
				ob.servername = trim('' + node.tls_sni);
			ob['client-fingerprint'] = trim('' + (node.utls_fingerprint ?? '')) || 'chrome';
			const rOpts = { 'public-key': pk };
			if (nonEmpty(node.reality_short_id)) {
				const sid = trim('' + node.reality_short_id);
				if (length(sid) > 16 || (length(sid) % 2) != 0 || !match(sid, /^[0-9a-fA-F]*$/))
					fail(label + ': Reality Short ID must be even-length hex (at most 16 chars).');
				rOpts['short-id'] = sid;
			}
			if (node.reality_support_x25519mlkem768 != '0')
				rOpts['support-x25519mlkem768'] = true;
			ob['reality-opts'] = rOpts;
		} else if (sec == 'tls') {
			ob.tls = true;
			applyMihomoTlsFields(ob, node, 'servername', true);
		} else {
			ob.tls = false;
		}
		return { name: label, kind: 'json', data: applyTfo(ob) };
	}

	if (t == 'trojan') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = { name: label, type: 'trojan', server, port, password: '' + node.password, udp: true };
		applyMihomoTransport(ob, node, label);
		applyMihomoTlsFields(ob, node, 'sni', true);
		return { name: label, kind: 'json', data: applyTfo(ob) };
	}

	if (t == 'shadowsocks') {
		const cipher = trim('' + (node.method ?? ''));
		if (!length(cipher))
			fail(label + ': encryption method is required.');
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		return {
			name: label,
			kind: 'json',
			data: applyTfo({ name: label, type: 'ss', server, port, cipher, password: '' + node.password, udp: true })
		};
	}

	if (t == 'tuic') {
		const uuid = trim('' + (node.uuid ?? ''));
		if (!length(uuid))
			fail(label + ': UUID is required.');
		const ob = { name: label, type: 'tuic', server, port, uuid, udp: true };
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		if (nonEmpty(node.congestion_control))
			ob['congestion-controller'] = trim('' + node.congestion_control);
		if (nonEmpty(node.udp_relay_mode))
			ob['udp-relay-mode'] = trim('' + node.udp_relay_mode);
		if (node.zero_rtt_handshake == '1')
			ob['reduce-rtt'] = true;
		applyMihomoTlsFields(ob, node, 'sni', false);
		return { name: label, kind: 'json', data: ob };
	}

	if (t == 'anytls') {
		if (!nonEmpty(node.password))
			fail(label + ': password is required.');
		const ob = { name: label, type: 'anytls', server, port, password: '' + node.password, udp: true };
		const checkSec = parseSeconds(node.idle_session_check_interval, 1, label, 'idle check interval');
		if (checkSec != null)
			ob['idle-session-check-interval'] = checkSec;
		const timeoutSec = parseSeconds(node.idle_session_timeout, 1, label, 'idle session timeout');
		if (timeoutSec != null)
			ob['idle-session-timeout'] = timeoutSec;
		const minIdle = int(node.min_idle_session ?? 0);
		if (minIdle > 0)
			ob['min-idle-session'] = minIdle;
		applyMihomoTlsFields(ob, node, 'sni', true);
		return { name: label, kind: 'json', data: applyTfo(ob) };
	}

	if (t == 'socks') {
		const ob = { name: label, type: 'socks5', server, port, udp: true };
		if (nonEmpty(node.username))
			ob.username = '' + node.username;
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		return { name: label, kind: 'json', data: applyTfo(ob) };
	}

	if (t == 'http') {
		const ob = { name: label, type: 'http', server, port };
		if (nonEmpty(node.username))
			ob.username = '' + node.username;
		if (nonEmpty(node.password))
			ob.password = '' + node.password;
		if (node.tls == '1') {
			ob.tls = true;
			applyMihomoTlsFields(ob, node, 'sni', false);
		}
		return { name: label, kind: 'json', data: applyTfo(ob) };
	}

	fail(label + ': unsupported protocol "' + t + '".');
}

function compileSubscription(sub, nodeNameMap) {
	if (type(sub) != 'object')
		fail('Invalid subscription definition.');
	const name = trim('' + (sub.name ?? ''));
	if (!match(name, /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/))
		fail((name || 'Subscription') + ': name must start with a letter/digit and contain only letters, digits, "_" or "-".');
	if (index(RESERVED_NAMES, lc(name)) >= 0)
		fail(name + ': reserved name cannot be used for a subscription.');
	const url = trim('' + (sub.url ?? ''));
	if (!match(lc(url), /^https?:\/\/[^ \t\r\n]+$/) || match(lc(url), /^https?:\/\/example\.com(\/|$)/))
		fail(name + ': enter a valid HTTP(S) subscription URL.');

	let interval = 86400;
	if (nonEmpty(sub.interval)) {
		const iv = trim('' + sub.interval);
		if (!match(iv, /^[0-9]+$/) || int(iv) < 60)
			fail(name + ': update interval must be at least 60 seconds.');
		interval = int(iv);
	}

	const proxy = trim('' + (sub.proxy ?? 'DIRECT')) || 'DIRECT';
	if (proxy != 'DIRECT' && !nodeNameMap[proxy])
		fail(name + ': pull proxy "' + proxy + '" is not an enabled manual node.');

	const provider = {
		type: 'http',
		url,
		path: './providers/' + name + '.yaml',
		interval,
		proxy,
		'health-check': {
			enable: true,
			url: DEFAULT_HEALTH_URL,
			interval: 300,
			lazy: true
		}
	};
	if (nonEmpty(sub.ua)) {
		const ua = trim('' + sub.ua);
		if (index(ua, '\n') >= 0 || index(ua, '\r') >= 0)
			fail(name + ': User-Agent cannot contain newlines.');
		provider.header = { 'User-Agent': [ ua ] };
	}
	if (nonEmpty(sub.filter))
		provider.filter = trim('' + sub.filter);
	if (nonEmpty(sub.exclude_filter))
		provider['exclude-filter'] = trim('' + sub.exclude_filter);

	return { name, data: provider };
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
	let hasProxyGroups = false;
	let hasProfile = false;

	let wrapped = false;
	let inTun = false;
	let tunIndent = -1;
	let inDns = false;
	let dnsIndent = -1;
	let inRules = false;
	let inGroups = false;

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
		if (match(line, /^profile:([ \t]|$)/)) {
			hasProfile = true;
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
			if (!match(rest, /^(\[[ \t]*\]|null|~)$/))
				hasProxyGroups = true;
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

	const proxyTarget = matchTarget || firstGroupName || (!hasProxyGroups ? 'main-out' : '');

	return { proxyMode, tproxyPort, yamlIpv6, dnsPort, fakeIp4, fakeIp6, proxyTarget, hasProxyGroups, hasProfile };
}

function parseClientSets(uci, ov, opts) {
	const macs = [];
	const ip4s = [];
	const ip6s = [];
	for (let opt in opts) {
		const val = (ov != null && exists(ov, opt)) ? ov[opt] : uci.get('mimogate', 'config', opt);
		for (let raw in splitTokens(val)) {
			const item = lc(raw);
			const v4 = parseIp4Cidr(item);
			const v6 = v4 == null ? parseIp6Cidr(item) : null;
			if (match(item, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				push(macs, item);
			else if (v4 != null)
				push(ip4s, v4);
			else if (v6 != null)
				push(ip6s, v6);
			else
				fail('Invalid access control entry "' + raw + '".');
		}
	}
	return { macs: unique(macs), ip4s: unique(ip4s), ip6s: unique(ip6s) };
}

function loadOverrides(overridePath) {
	if (!overridePath)
		return null;
	const raw = fs.readfile(overridePath);
	if (raw == null)
		fail('Could not read override file.');
	let ov;
	try {
		ov = json(raw);
	} catch (e) {
		fail('Invalid override JSON: ' + e);
	}
	return type(ov) == 'object' ? ov : null;
}

function collectSources(uci, ov, checkSkeleton) {
	const rawNodes = [];
	const rawSubs = [];
	if (type(ov?.nodes) == 'array') {
		for (let n in ov.nodes)
			push(rawNodes, n);
	} else {
		uci.foreach('mimogate', 'node', sec => { push(rawNodes, sec); });
	}
	if (type(ov?.subscriptions) == 'array') {
		for (let s in ov.subscriptions)
			push(rawSubs, s);
	} else {
		uci.foreach('mimogate', 'subscription', sec => { push(rawSubs, sec); });
	}

	const compiledNodes = [];
	const nodeNames = {};
	for (let n in rawNodes) {
		if (type(n) != 'object' || n.enabled == '0')
			continue;
		const built = compileNode(n);
		if (nodeNames[built.name])
			fail('Duplicate proxy node name: ' + built.name);
		nodeNames[built.name] = true;
		push(compiledNodes, built);
	}

	const compiledSubs = [];
	const subNames = {};
	for (let s in rawSubs) {
		if (type(s) != 'object' || s.enabled == '0')
			continue;
		const built = compileSubscription(s, nodeNames);
		if (subNames[built.name])
			fail('Duplicate subscription name: ' + built.name);
		subNames[built.name] = true;
		push(compiledSubs, built);
	}

	if (!length(compiledNodes) && !length(compiledSubs)) {
		if (checkSkeleton) {
			push(compiledNodes, {
				name: 'mimogate-skeleton',
				kind: 'json',
				data: { name: 'mimogate-skeleton', type: 'socks5', server: '127.0.0.1', port: 1080 }
			});
		} else {
			fail('No enabled proxy nodes or subscriptions. Enable at least one on the Node management page.');
		}
	}

	return { nodes: compiledNodes, subs: compiledSubs };
}

function cmdPrepare(src, dst, opts) {
	const raw = fs.readfile(src);
	if (raw == null)
		fail('Could not read configuration file: ' + src);

	const info = inspectFields(src);
	const uci = cursor();
	const ov = loadOverrides(opts?.override);
	const cfgOpt = (k, def) => (ov != null && exists(ov, k)) ? ov[k] : (uci.get('mimogate', 'config', k) ?? def);
	const checkSkeleton = !!opts?.skeleton;

	const inboundMode = lc(trim('' + cfgOpt('inbound_mode', 'tun')));
	if (inboundMode != 'tproxy' && inboundMode != 'tun')
		fail('Inbound mode must be "tproxy" or "tun".');

	const tproxyPort = 7893;
	if (inboundMode == 'tproxy' && info.dnsPort == tproxyPort)
		fail('TProxy listen port cannot conflict with DNS listen port (' + tproxyPort + ').');

	const sources = collectSources(uci, ov, checkSkeleton);

	let aclMode = lc(trim('' + cfgOpt('acl_mode', 'all')));
	if (index([ 'all', 'bypass', 'proxy' ], aclMode) < 0)
		aclMode = 'all';

	const ipv6Support = cfgOpt('ipv6_support', '1') != '0';
	const gcl = parseClientSets(uci, ov, [ 'global_clients' ]);
	if (aclMode == 'bypass') {
		const aclOpts = ipv6Support ? [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ] : [ 'acl_mac', 'acl_ipv4' ];
		const acl = parseClientSets(uci, ov, aclOpts);
		const blocked = {};
		for (let x in [ ...acl.macs, ...acl.ip4s ]) blocked[x] = true;
		for (let x in acl.ip6s) blocked[expandIp6Key(x)] = true;
		for (let x in [ ...gcl.macs, ...gcl.ip4s, ...gcl.ip6s ]) {
			if (blocked[index(x, ':') >= 0 && index(x, '/') >= 0 ? expandIp6Key(x) : x])
				fail('Global proxy client conflicts with bypass list: ' + x);
		}
	}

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
	let inRulesSec = false, rulesPending = false, rulesInjected = false;

	const flushPendingRules = (indent) => {
		if (!rulesPending)
			return;
		for (let r in injectedRules)
			push(out, '  ' + indent + '- ' + sprintf('%J', r));
		rulesPending = false;
		rulesInjected = true;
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
			if (match(line, /^proxies:([ \t]|$)/))
				fail('Proxy nodes are managed on the Node management page. Remove proxies from the YAML configuration.');
			if (match(line, /^proxy-providers:([ \t]|$)/))
				fail('Subscriptions are managed on the Node management page. Remove proxy-providers from the YAML configuration.');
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

		push(out, '  ' + line);
	}
	if (inRulesSec)
		flushPendingRules('  ');

	if (invalid)
		fail('Use a single YAML document.');

	const tunDev = getenv('TUN_DEVICE') || 'mimogate0';
	const coreMark = int(getenv('CORE_MARK') || '536870912');
	const panelEnabled = cfgOpt('panel_enabled', '0') == '1';
	const rawPort = trim('' + cfgOpt('panel_port', '9090'));
	const panelPort = (match(rawPort, /^[0-9]+$/) && int(rawPort) >= 1 && int(rawPort) <= 65535) ? int(rawPort) : 0;
	if (panelEnabled && panelPort == 0)
		fail('Dashboard listen port must be between 1 and 65535.');
	if (panelEnabled && info.dnsPort >= 1 && panelPort == info.dnsPort)
		fail('Dashboard listen port cannot conflict with DNS listen port (' + info.dnsPort + ').');
	if (panelEnabled && inboundMode == 'tproxy' && panelPort == tproxyPort)
		fail('Dashboard listen port cannot conflict with TProxy listen port (' + tproxyPort + ').');
	const panelSecret = cfgOpt('panel_secret', '');
	const panelUrl = DEFAULT_PANEL_URL;
	let logLevel = lc(trim('' + cfgOpt('log_level', '')));
	if (index([ 'error', 'warning', 'info', 'debug' ], logLevel) < 0)
		logLevel = 'warning';

	push(out, '<<: *mimogateConfig', 'routing-mark: ' + coreMark, 'log-level: ' + logLevel);

	if (!info.hasProfile) {
		push(out,
			'profile:',
			'  store-selected: true'
		);
	}

	if (panelEnabled) {
		const dualStack = trim(fs.readfile('/proc/sys/net/ipv6/bindv6only', 16) ?? '') == '0';
		const listenHost = dualStack ? '[::]' : '0.0.0.0';
		push(out,
			'external-controller: "' + listenHost + ':' + panelPort + '"',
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
			'  stack: mips',
			'  congestion-controller: bbr',
			'  device: ' + tunDev,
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

	if (length(sources.nodes)) {
		push(out, 'proxies:');
		for (let n in sources.nodes) {
			if (n.kind == 'json') {
				push(out, '  - ' + sprintf('%J', n.data));
			} else {
				push(out, '  - name: ' + sprintf('%J', n.name));
				for (let l in n.lines)
					push(out, '    ' + l);
			}
		}
	}

	if (length(sources.subs)) {
		push(out, 'proxy-providers:');
		for (let s in sources.subs)
			push(out, '  ' + sprintf('%J', s.name) + ': ' + sprintf('%J', s.data));
	}

	if (!info.hasProxyGroups) {
		const nodeNames = map(sources.nodes, n => n.name);
		const subNames = map(sources.subs, s => s.name);
		const multi = (length(nodeNames) > 1 || length(subNames) > 0);
		const groups = [];
		const mainGroup = { name: 'main-out', type: 'select' };
		const mainProxies = [];
		if (multi)
			push(mainProxies, 'auto');
		for (let nm in nodeNames)
			push(mainProxies, nm);
		if (length(mainProxies))
			mainGroup.proxies = mainProxies;
		if (length(subNames))
			mainGroup.use = subNames;
		push(groups, mainGroup);

		if (multi) {
			if (length(nodeNames)) {
				const fbProxies = [ ...nodeNames ];
				if (length(subNames))
					push(fbProxies, 'sub-auto');
				push(groups, {
					name: 'auto',
					type: 'fallback',
					proxies: fbProxies,
					url: DEFAULT_HEALTH_URL,
					interval: 300,
					lazy: true
				});
				if (length(subNames)) {
					push(groups, {
						name: 'sub-auto',
						type: 'url-test',
						hidden: true,
						use: subNames,
						url: DEFAULT_HEALTH_URL,
						interval: 300,
						tolerance: 50,
						lazy: true
					});
				}
			} else {
				push(groups, {
					name: 'auto',
					type: 'url-test',
					use: subNames,
					url: DEFAULT_HEALTH_URL,
					interval: 300,
					tolerance: 50,
					lazy: true
				});
			}
		}
		push(out, 'proxy-groups:');
		for (let g in groups)
			push(out, '  - ' + sprintf('%J', g));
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

function emitAclDispatch(lines, aclMode, acl, gcl, targetChain) {
	if (aclMode == 'bypass') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac return');
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 return');
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 return');
		push(lines, '\t\tgoto ' + targetChain);
	} else if (aclMode == 'proxy') {
		if (length(acl.macs)) push(lines, '\t\tether saddr @acl_mac goto ' + targetChain);
		if (length(acl.ip4s)) push(lines, '\t\tip saddr @acl_ip4 goto ' + targetChain);
		if (length(acl.ip6s)) push(lines, '\t\tip6 saddr @acl_ip6 goto ' + targetChain);
		if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto ' + targetChain);
		if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto ' + targetChain);
		if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto ' + targetChain);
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

	// Ports (single ports or start-end ranges)
	const rawPorts = uci.get('mimogate', 'config', 'ports') || trim(fs.readfile(DEFAULT_PORTS_FILE) || '');
	const portList = unique(filter(map(splitTokens(rawPorts), p => parsePortRange(p, '-', false)?.text), p => p != null));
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
		ipv6Bypass = 'meta nfproto ipv6 return';
	}

	// ACL & global proxy clients
	let aclMode = uci.get('mimogate', 'config', 'acl_mode') || 'all';
	if (aclMode != 'bypass' && aclMode != 'proxy')
		aclMode = 'all';

	const aclOpts = ipv6Support ? [ 'acl_mac', 'acl_ipv4', 'acl_ipv6' ] : [ 'acl_mac', 'acl_ipv4' ];
	const acl = aclMode != 'all' ? parseClientSets(uci, null, aclOpts) : { macs: [], ip4s: [], ip6s: [] };
	const gcl = parseClientSets(uci, null, [ 'global_clients' ]);
	const hasGlobal = length(gcl.macs) > 0 || length(gcl.ip4s) > 0 || length(gcl.ip6s) > 0;

	const rawDnsmasqPort = uci.get_first('dhcp', 'dnsmasq', 'port');
	const dnsmasqPort = (rawDnsmasqPort == null || rawDnsmasqPort == '') ? 53 : (match(rawDnsmasqPort, /^[0-9]+$/) ? int(rawDnsmasqPort) : 0);

	const rawDirectDns = uci.get('mimogate', 'config', 'direct_dns') || '';
	const directDns = validIpv4(rawDirectDns) ? rawDirectDns : DEFAULT_DIRECT_DNS;

	const ip4LocalGuard = info.fakeIp4 ? ('ip daddr != ' + info.fakeIp4 + ' ') : '';
	const ip6LocalGuard = info.fakeIp6 ? ('ip6 daddr != ' + info.fakeIp6 + ' ') : '';

	const emitPrivateGuards = target => {
		if (ipv6Bypass)
			push(target, '\t\t' + ipv6Bypass);
		push(target,
			'\t\t' + ip4LocalGuard + 'ip daddr @private4 return',
			'\t\t' + ip6LocalGuard + 'ip6 daddr @private6 return',
			'\t\tfib daddr type { local, broadcast, multicast, anycast } return'
		);
	};

	const emitBypassChain = (target, name, terminal) => {
		const doChain = name + '_do';
		push(target, '\tchain ' + name + ' {');
		emitPrivateGuards(target);
		push(target,
			'\t\tip daddr @cn4 return',
			'\t\tip6 daddr @cn6 return',
			'\t\tgoto ' + doChain,
			'\t}',
			'\tchain ' + doChain + ' {'
		);
		if (ipv6Reject)
			push(target, '\t\t' + ipv6Reject);
		if (quicReject)
			push(target, '\t\tudp dport { 80, 443 } reject');
		push(target, '\t\t' + terminal, '\t}');
	};

	const portFlags = index(join(',', portList), '-') >= 0 ? 'flags interval; auto-merge; ' : '';
	const lines = [
		'table inet mimogate {',
		'\tset ports { type inet_service; ' + portFlags + 'elements = { ' + join(', ', portList) + ' }; }',
		'\tset private4 { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }; }',
		'\tset private6 { type ipv6_addr; flags interval; auto-merge; elements = { ::/128, ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 }; }',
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
		emitBypassChain(lines, 'bypass', 'goto tproxy_do');
		emitBypassChain(lines, 'bypass_out', 'meta mark set meta mark | ' + tunMark);
	} else {
		emitBypassChain(lines, 'bypass', 'meta mark set meta mark | ' + tunMark);
	}

	if (hasGlobal) {
		push(lines, '\tchain bypass_global {');
		emitPrivateGuards(lines);
		push(lines, '\t\tgoto bypass_do', '\t}');
	}

	const hasAnyPort = hasGlobal || info.fakeIp4 != '' || info.fakeIp6 != '';
	push(lines,
		'\tchain lan_proxy {',
		'\t\tudp dport { 67, 68, 546, 547 } return'
	);
	if (hasAnyPort) {
		if (length(gcl.macs)) push(lines, '\t\tether saddr @global_mac goto bypass_global');
		if (length(gcl.ip4s)) push(lines, '\t\tip saddr @global_ip4 goto bypass_global');
		if (length(gcl.ip6s)) push(lines, '\t\tip6 saddr @global_ip6 goto bypass_global');
		if (info.fakeIp4) push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto bypass');
		if (info.fakeIp6) push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto bypass');
		push(lines, '\t\tth dport @ports goto bypass');
	} else {
		push(lines, '\t\tgoto bypass');
	}
	push(lines,
		'\t}',
		'\tchain prerouting {',
		'\t\ttype filter hook prerouting priority -90; policy accept;'
	);
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tiifname "lo" meta mark & ' + tunMark + ' != 0 meta l4proto { tcp, udp } goto tproxy_do');
	push(lines,
		'\t\tiifname != { ' + lanDevExpr + ' } return',
		'\t\tmeta l4proto != { tcp, udp } return'
	);
	if (!hasAnyPort)
		push(lines, '\t\tth dport != @ports return');
	if (info.proxyMode == 'tproxy')
		push(lines, '\t\tmeta l4proto tcp socket transparent 1 socket wildcard 0 meta mark set meta mark | ' + tunMark + ' accept');
	push(lines,
		'\t\tct direction reply return',
		'\t\tct status dnat return'
	);
	emitAclDispatch(lines, aclMode, acl, gcl, 'lan_proxy');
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
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return',
			'\t\tfib daddr type local return'
		);
		emitAclDispatch(lines, aclMode, acl, gcl, 'dns_hijack_do');
		push(lines, '\t}');
	}

	const hasAclDns4 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(acl.macs) > 0 || length(acl.ip4s) > 0));
	const hasAclDns6 = (aclMode == 'proxy') || (aclMode == 'bypass' && (length(acl.macs) > 0 || length(acl.ip6s) > 0));

	if (info.dnsPort >= 1 && (hasAclDns4 || length(unselectedDevs) > 0)) {
		push(lines,
			'\tchain dns_bypass {',
			'\t\ttype nat hook prerouting priority dstnat - 5; policy accept;',
			'\t\tmeta nfproto != ipv4 return',
			'\t\tmeta l4proto != { tcp, udp } return',
			'\t\tth dport != 53 return',
			'\t\tfib daddr type != local return'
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

	if (info.dnsPort >= 1 && (hasAclDns6 || length(unselectedDevs) > 0)) {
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
		'\t\tct direction reply return'
	);
	if (info.fakeIp4 || info.fakeIp6) {
		push(lines, '\t\tudp dport { 67, 547 } return');
		if (info.fakeIp4)
			push(lines, '\t\tip daddr ' + info.fakeIp4 + ' goto ' + outChain);
		if (info.fakeIp6)
			push(lines, '\t\tip6 daddr ' + info.fakeIp6 + ' goto ' + outChain);
		push(lines,
			'\t\tth dport != @ports return',
			'\t\tudp dport 123 return',
			'\t\tgoto ' + outChain
		);
	} else {
		push(lines,
			'\t\tth dport != @ports return',
			'\t\tudp dport { 67, 123, 547 } return',
			'\t\tgoto ' + outChain
		);
	}
	push(lines, '\t}', '}');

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
		const v4Item = parseIp4Cidr(item);
		const v6Item = v4Item == null ? parseIp6Cidr(item) : null;
		if (v4Item != null)
			push(v4, v4Item);
		else if (v6Item != null)
			push(v6, v6Item);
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
if (cmd == 'prepare') {
	const opts = { skeleton: false, override: null };
	const pos = [];
	for (let i = 1; i < length(ARGV); i++) {
		if (ARGV[i] == '--skeleton')
			opts.skeleton = true;
		else if (ARGV[i] == '--override' && i + 1 < length(ARGV))
			opts.override = ARGV[++i];
		else
			push(pos, ARGV[i]);
	}
	if (length(pos) != 2)
		fail('Usage: config-helper.uc prepare [--skeleton] [--override file] <src> <dst>');
	cmdPrepare(pos[0], pos[1], opts);
} else if (cmd == 'firewall' && length(ARGV) == 3)
	cmdFirewall(ARGV[1], ARGV[2]);
else if (cmd == 'build-cn-nft' && length(ARGV) == 3)
	cmdBuildCnNft(ARGV[1], ARGV[2]);
else
	fail('Usage: config-helper.uc <prepare [--skeleton] [--override file] src dst | firewall src dst | build-cn-nft src dst>');
