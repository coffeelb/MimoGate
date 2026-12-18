#!/usr/bin/ucode
'use strict';

import * as socket from 'socket';

const API_SOCK = getenv('API_SOCKET') || '/var/run/mimogate/api.sock';
const MAX_RESP = 2 * 1024 * 1024;

function emit(obj) {
	print(sprintf('%J\n', obj));
	exit(0);
}

function fail(message, detail) {
	const out = { ok: false, message };
	if (detail)
		out.detail = detail;
	emit(out);
}

function encodeUri(str) {
	const s = '' + (str ?? '');
	let out = '';
	for (let i = 0; i < length(s); i++) {
		const b = ord(s, i);
		if ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
		    b == 45 || b == 46 || b == 95 || b == 126)
			out += substr(s, i, 1);
		else
			out += sprintf('%%%02X', b);
	}
	return out;
}

function decodeChunked(raw) {
	let out = '';
	let pos = 0;
	const total = length(raw);
	while (pos < total) {
		const crlf = index(raw, '\r\n', pos);
		if (crlf < 0)
			break;
		const hexStr = replace(trim(substr(raw, pos, crlf - pos)), /;.*$/, '');
		if (!match(hexStr, /^[0-9a-fA-F]+$/))
			break;
		const size = hex(hexStr);
		pos = crlf + 2;
		if (size <= 0)
			break;
		if (pos + size > total)
			return out + substr(raw, pos);
		out += substr(raw, pos, size);
		pos += size + 2;
	}
	return out;
}

function apiRequest(method, path, body, timeoutSec) {
	const sock = socket.connect(API_SOCK, null, null, 2000);
	if (!sock)
		return { ok: false, status: 0, error: 'Could not connect to Mihomo control socket.' };

	sock.setopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, { sec: timeoutSec || 3, usec: 0 });
	sock.setopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, { sec: 2, usec: 0 });

	const payload = body != null ? sprintf('%J', body) : '';
	let req = method + ' ' + path + ' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n';
	if (body != null)
		req += 'Content-Type: application/json\r\nContent-Length: ' + length(payload) + '\r\n';
	req += '\r\n' + payload;

	let sent = 0;
	while (sent < length(req)) {
		const n = sock.send(substr(req, sent));
		if (n == null || n <= 0) {
			sock.close();
			return { ok: false, status: 0, error: 'Failed to send request to Mihomo API.' };
		}
		sent += n;
	}

	let raw = '';
	while (length(raw) < MAX_RESP) {
		const chunk = sock.recv(16384);
		if (chunk == null) {
			sock.close();
			return { ok: false, status: 0, error: 'Timed out waiting for Mihomo API response.' };
		}
		if (chunk == '')
			break;
		raw += chunk;
	}
	sock.close();

	const sep = index(raw, '\r\n\r\n');
	if (sep < 0)
		return { ok: false, status: 0, error: 'Invalid response from Mihomo API.' };

	const head = substr(raw, 0, sep);
	let respBody = substr(raw, sep + 4);
	const firstLine = split(head, '\r\n')[0] || '';
	const sm = match(firstLine, /^HTTP\/[0-9.]+[ \t]+([0-9]{3})/);
	const status = sm ? int(sm[1]) : 0;

	if (index(lc(head), 'transfer-encoding: chunked') >= 0)
		respBody = decodeChunked(respBody);

	let data = null;
	if (length(trim(respBody)) > 0) {
		try {
			data = json(respBody);
		} catch (e) {
			return { ok: false, status, error: 'Invalid JSON from Mihomo API.' };
		}
	}
	if (status < 200 || status >= 300)
		return { ok: false, status, error: data?.message || ('Mihomo API returned HTTP ' + status + '.') };

	return { ok: true, status, data };
}

function resolveLeaf(proxies, startName) {
	let cur = '' + (startName ?? '');
	const seen = {};
	for (let step = 0; step < 5 && length(cur) && !seen[cur]; step++) {
		seen[cur] = true;
		const p = proxies[cur];
		if (!p || type(p.now) != 'string' || !length(p.now) || p.now == cur)
			break;
		cur = p.now;
	}
	return cur;
}

function cmdProxies() {
	const res = apiRequest('GET', '/proxies', null, 3);
	if (!res.ok)
		fail(res.error);

	const proxies = res.data?.proxies;
	if (type(proxies) != 'object')
		fail('Invalid proxies payload from Mihomo API.');

	const names = [];
	let hasGlobal = false;
	for (let k, v in proxies) {
		if (v?.type != 'Selector' || v?.hidden)
			continue;
		if (k == 'GLOBAL') {
			hasGlobal = true;
			continue;
		}
		push(names, k);
	}
	sort(names, (a, b) => (a == 'main-out' ? -1 : b == 'main-out' ? 1 : (a < b ? -1 : a > b ? 1 : 0)));
	if (!length(names) && hasGlobal)
		push(names, 'GLOBAL');

	const groups = [];
	for (let gName in names) {
		const g = proxies[gName];
		const now = '' + (g?.now ?? '');
		const leaf = resolveLeaf(proxies, now);
		const items = [];
		for (let nm in (type(g?.all) == 'array' ? g.all : [])) {
			const p = proxies[nm];
			const isGroup = (type(p?.all) == 'array');
			const pLeaf = isGroup ? resolveLeaf(proxies, p?.now ?? '') : '';
			const entry = {
				name: nm,
				type: '' + (p?.type ?? ''),
				provider: '' + (p?.['provider-name'] ?? '')
			};
			if (isGroup && pLeaf && pLeaf != nm)
				entry.now = pLeaf;
			push(items, entry);
		}
		push(groups, {
			name: gName,
			now,
			effective: (leaf && leaf != now) ? leaf : '',
			items
		});
	}

	emit({ ok: true, groups });
}

function cmdSelect(group, name) {
	if (!length(group) || !length(name))
		fail('Proxy group and node name are required.');
	const res = apiRequest('PUT', '/proxies/' + encodeUri(group), { name }, 3);
	if (!res.ok)
		fail(res.error);
	emit({ ok: true, group, name });
}

const cmd = ARGV[0];
if (cmd == 'proxies')
	cmdProxies();
else if (cmd == 'select' && length(ARGV) >= 3)
	cmdSelect(ARGV[1], ARGV[2]);
else
	fail('Usage: mihomo-api.uc <proxies | select group name>');
