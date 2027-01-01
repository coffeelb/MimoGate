// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require form';
'require rpc';
'require uci';
'require ui';
'require view';

const checkNodes = rpc.declare({
	object: 'mimogate',
	method: 'check_nodes',
	params: [ 'payload' ],
	reject: true
});

const PROTO_LABELS = {
	hysteria2: 'Hysteria2',
	vless: 'VLESS',
	trojan: 'Trojan',
	shadowsocks: 'Shadowsocks',
	tuic: 'TUIC',
	anytls: 'AnyTLS',
	socks: 'SOCKS5',
	http: 'HTTP',
	raw: 'Raw YAML'
};

const SS_METHODS = [
	'2022-blake3-aes-128-gcm',
	'2022-blake3-aes-256-gcm',
	'2022-blake3-chacha20-poly1305',
	'aes-256-gcm',
	'aes-128-gcm',
	'chacha20-ietf-poly1305',
	'xchacha20-ietf-poly1305',
	'none'
];

const UTLS_FPS = [ 'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized' ];
const RESERVED_NAMES = new Set([ 'direct', 'reject', 'reject-drop', 'pass', 'compatible', 'main-out', 'auto', 'manual' ]);
const DEFAULT_EXCLUDE_FILTER = '(?i)剩余|到期|官网|流量|重置|过期';

function rpcError(res, fallback) {
	const detail = typeof res?.detail === 'string' ? res.detail.trim() : '';
	return [ res?.message ? _(res.message) : fallback, detail ? _(detail) : '' ].filter(Boolean).join('\n');
}

function decodeBase64Utf8(str) {
	let b64 = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
	while (b64.length % 4)
		b64 += '=';
	const bin = atob(b64);
	return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}

function safeDecodeComponent(s) {
	try { return decodeURIComponent(String(s || '')); }
	catch (e) { return String(s || ''); }
}

function safeDecodeQuery(s) {
	try { return decodeURIComponent(String(s || '').replace(/\+/g, '%20')); }
	catch (e) { return String(s || ''); }
}

function splitHostPort(hostPort) {
	const s = String(hostPort || '').trim();
	const m = s.startsWith('[') ? s.match(/^\[([^\]]+)\]:(\d+)$/) : s.match(/^(.+):(\d+)$/);
	if (!m) return null;
	const port = +m[2];
	if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
	return { host: m[1], port: String(port) };
}

function parseQuery(qs) {
	const out = {};
	for (const pair of (qs ? qs.split('&') : [])) {
		if (!pair) continue;
		const eq = pair.indexOf('=');
		out[safeDecodeQuery(eq >= 0 ? pair.slice(0, eq) : pair)] = eq >= 0 ? safeDecodeQuery(pair.slice(eq + 1)) : '';
	}
	return out;
}

const isTruthy = v => [ '1', 'true', 'yes', 'on' ].includes(String(v || '').toLowerCase());
const setIf = (obj, key, val) => { if (val) obj[key] = val; };

function applyTransport(node, qVal) {
	const tr = qVal([ 'type', 'transport' ]).toLowerCase();
	if (tr === 'ws' || tr === 'httpupgrade') {
		node.transport = tr;
		setIf(node, `${tr}_path`, qVal([ 'path' ]));
		setIf(node, `${tr}_host`, qVal([ 'host' ]));
	} else if (tr === 'grpc') {
		node.transport = tr;
		setIf(node, 'grpc_service_name', qVal([ 'serviceName', 'service_name' ]));
	} else {
		node.transport = 'tcp';
	}
}

function applyTls(node, qVal, allowUtls, defFp) {
	setIf(node, 'tls_sni', qVal([ 'sni', 'peer', 'serverName' ]));
	if (isTruthy(qVal([ 'allowInsecure', 'allow_insecure', 'insecure' ])))
		node.tls_insecure = '1';
	setIf(node, 'tls_alpn', qVal([ 'alpn' ]));
	if (!allowUtls)
		return;
	const fp = qVal([ 'fp', 'fingerprint' ]);
	if (fp) {
		node.utls_enabled = '1';
		node.utls_fingerprint = fp;
	} else if (defFp) {
		node.utls_fingerprint = defFp;
	}
}

function parseMbps(raw) {
	const m = String(raw || '').trim().match(/^(\d+(?:\.\d+)?)/);
	if (!m) return '';
	const n = Math.round(parseFloat(m[1]));
	return n > 0 ? String(n) : '';
}

function parsePortHopSpec(raw) {
	const tokens = String(raw || '').split(/[, \t]+/).map(s => s.trim()).filter(Boolean);
	if (!tokens.length) return [];
	const ranges = [];
	for (const tok of tokens) {
		const m = tok.match(/^(\d+)(?:[:-](\d+))?$/);
		if (!m) return null;
		const a = +m[1], b = m[2] != null ? +m[2] : a;
		if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
		ranges.push({ a, b, text: a === b ? String(a) : `${a}-${b}` });
	}
	const sorted = [ ...ranges ].sort((x, y) => (x.a - y.a) || (x.b - y.b));
	for (let i = 1; i < sorted.length; i++) {
		if (sorted[i].a <= sorted[i - 1].b)
			return 'overlap';
	}
	return ranges.map(r => r.text);
}

function parseShareUri(rawLine) {
	const sm = String(rawLine || '').trim().match(/^([a-zA-Z0-9+.-]+):\/\/(.*)$/);
	if (!sm)
		throw new Error(_('Invalid share link format.'));

	const scheme = sm[1].toLowerCase();
	let rest = sm[2];
	const hashIdx = rest.indexOf('#');
	const fragment = hashIdx >= 0 ? safeDecodeComponent(rest.slice(hashIdx + 1)).trim() : '';
	if (hashIdx >= 0) rest = rest.slice(0, hashIdx);

	const qIdx = rest.indexOf('?');
	const query = qIdx >= 0 ? parseQuery(rest.slice(qIdx + 1)) : {};
	if (qIdx >= 0) rest = rest.slice(0, qIdx);

	const qVal = (keys) => keys.map(k => query[k]).find(v => v != null && v !== '') || '';

	if (scheme === 'ss') {
		const atIdx = rest.lastIndexOf('@');
		let userinfo, hpPart;
		if (atIdx >= 0) {
			const dec = safeDecodeComponent(rest.slice(0, atIdx));
			userinfo = dec.includes(':') ? dec : decodeBase64Utf8(dec);
			hpPart = rest.slice(atIdx + 1).replace(/\/+$/, '');
		} else {
			const decoded = decodeBase64Utf8(rest.replace(/\/+$/, ''));
			const dAt = decoded.lastIndexOf('@');
			if (dAt < 0) throw new Error(_('Invalid Shadowsocks link.'));
			userinfo = decoded.slice(0, dAt);
			hpPart = decoded.slice(dAt + 1);
		}
		const colon = userinfo.indexOf(':');
		if (colon <= 0) throw new Error(_('Invalid Shadowsocks credentials.'));
		const hp = splitHostPort(hpPart);
		if (!hp) throw new Error(_('Invalid Shadowsocks server address.'));
		return {
			enabled: '1',
			type: 'shadowsocks',
			label: fragment || qVal([ 'remark' ]) || `${hp.host}:${hp.port}`,
			server: hp.host,
			server_port: hp.port,
			method: userinfo.slice(0, colon),
			password: userinfo.slice(colon + 1)
		};
	}

	const atIdx = rest.lastIndexOf('@');
	if (atIdx < 0 && scheme !== 'socks' && scheme !== 'socks5')
		throw new Error(_('Missing server credentials in link.'));

	const userinfo = atIdx >= 0 ? rest.slice(0, atIdx) : '';
	const hp = splitHostPort((atIdx >= 0 ? rest.slice(atIdx + 1) : rest).replace(/\/+$/, ''));
	if (!hp)
		throw new Error(_('Invalid server address or port.'));

	const makeNode = (type, extra) => Object.assign({
		enabled: '1',
		type,
		label: fragment || qVal([ 'remark' ]) || `${hp.host}:${hp.port}`,
		server: hp.host,
		server_port: hp.port
	}, extra);

	if (scheme === 'hy2' || scheme === 'hysteria2') {
		const password = safeDecodeComponent(userinfo) || qVal([ 'password', 'auth' ]);
		if (!password) throw new Error(_('Missing Hysteria2 password.'));
		const node = makeNode('hysteria2', { password });
		applyTls(node, qVal, false);
		const obfsPw = qVal([ 'obfs-password', 'obfs_password' ]);
		if (qVal([ 'obfs' ]).toLowerCase() === 'salamander' && obfsPw) {
			node.obfs_type = 'salamander';
			node.obfs_password = obfsPw;
		}
		const mport = qVal([ 'mport' ]);
		if (mport) node.server_ports = mport.replace(/:/g, '-');
		const mhop = qVal([ 'mhop' ]).replace(/[sS]$/, '');
		if (/^\d+$/.test(mhop) && +mhop >= 5) node.hop_interval = mhop;
		setIf(node, 'up_mbps', parseMbps(qVal([ 'upmbps', 'up' ])));
		setIf(node, 'down_mbps', parseMbps(qVal([ 'downmbps', 'down' ])));
		return node;
	}

	if (scheme === 'vless') {
		const uuid = safeDecodeComponent(userinfo);
		if (!uuid) throw new Error(_('Missing VLESS UUID.'));
		const node = makeNode('vless', { uuid });
		setIf(node, 'flow', qVal([ 'flow' ]));
		setIf(node, 'packet_encoding', qVal([ 'packetEncoding', 'packet_encoding' ]));
		applyTransport(node, qVal);
		const sec = qVal([ 'security' ]).toLowerCase();
		const pbk = qVal([ 'pbk', 'publicKey' ]);
		if (sec === 'reality' || pbk) {
			node.security = 'reality';
			node.reality_public_key = pbk;
			setIf(node, 'reality_short_id', qVal([ 'sid', 'shortId' ]));
			applyTls(node, qVal, true, 'chrome');
			delete node.utls_enabled;
		} else if (sec === 'tls') {
			node.security = 'tls';
			applyTls(node, qVal, true);
		} else {
			node.security = 'none';
		}
		return node;
	}

	if (scheme === 'trojan') {
		const password = safeDecodeComponent(userinfo);
		if (!password) throw new Error(_('Missing Trojan password.'));
		const node = makeNode('trojan', { password });
		applyTransport(node, qVal);
		applyTls(node, qVal, true);
		return node;
	}

	if (scheme === 'tuic') {
		const colon = userinfo.indexOf(':');
		const uuid = safeDecodeComponent(colon >= 0 ? userinfo.slice(0, colon) : userinfo);
		if (!uuid) throw new Error(_('Missing TUIC UUID.'));
		const node = makeNode('tuic', { uuid });
		if (colon >= 0 && userinfo.slice(colon + 1)) node.password = safeDecodeComponent(userinfo.slice(colon + 1));
		setIf(node, 'congestion_control', qVal([ 'congestion_control', 'congestion' ]));
		setIf(node, 'udp_relay_mode', qVal([ 'udp_relay_mode' ]));
		if (isTruthy(qVal([ 'zero_rtt_handshake', '0rtt', 'reduce_rtt' ]))) node.zero_rtt_handshake = '1';
		applyTls(node, qVal, false);
		return node;
	}

	if (scheme === 'anytls') {
		const password = safeDecodeComponent(userinfo);
		if (!password) throw new Error(_('Missing AnyTLS password.'));
		const node = makeNode('anytls', { password });
		applyTls(node, qVal, true);
		const chk = qVal([ 'idle_session_check_interval' ]).replace(/[sS]$/, '');
		const tmo = qVal([ 'idle_session_timeout' ]).replace(/[sS]$/, '');
		const min = qVal([ 'min_idle_session' ]);
		if (/^\d+$/.test(chk) && +chk >= 1) node.idle_session_check_interval = chk;
		if (/^\d+$/.test(tmo) && +tmo >= 1) node.idle_session_timeout = tmo;
		if (/^\d+$/.test(min) && +min >= 0) node.min_idle_session = min;
		return node;
	}

	if (scheme === 'socks' || scheme === 'socks5') {
		let cred = safeDecodeComponent(userinfo);
		if (cred && !cred.includes(':')) {
			try {
				const decoded = decodeBase64Utf8(cred);
				if (decoded.includes(':') && !/[\x00-\x1f\x7f\ufffd]/.test(decoded))
					cred = decoded;
			} catch (e) {}
		}
		const colon = cred.indexOf(':');
		const node = makeNode('socks', {});
		if (cred) {
			node.username = colon >= 0 ? cred.slice(0, colon) : cred;
			if (colon >= 0) node.password = cred.slice(colon + 1);
		}
		return node;
	}

	throw new Error(_('Unsupported link scheme: %s').format(scheme));
}

function nodeSummary(sec) {
	const t = (sec?.type || '').toLowerCase();
	if (t === 'raw') {
		const raw = String(sec?.raw_yaml || sec?.raw_json || '').trim();
		if (raw.startsWith('{')) {
			try {
				const obj = JSON.parse(raw);
				const ep = obj?.server ? `${obj.server}${obj.port ? ':' + obj.port : ''}` : '—';
				return { endpoint: ep, summary: obj?.type ? `raw · ${obj.type}` : 'raw' };
			} catch (e) {
				return { endpoint: '—', summary: 'raw' };
			}
		}
		const tm = raw.match(/^\s*(?:-\s+)?type:\s*["']?([^\s"'#]+)/m);
		const sm = raw.match(/^\s*server:\s*["']?([^\s"'#]+)/m);
		const pm = raw.match(/^\s*port:\s*["']?(\d+)/m);
		const ep = sm ? `${sm[1]}${pm ? ':' + pm[1] : ''}` : '—';
		return { endpoint: ep, summary: tm ? `raw · ${tm[1]}` : 'raw' };
	}

	const endpoint = sec?.server ? `${sec.server}${sec.server_port ? ':' + sec.server_port : ''}` : '—';
	const parts = [];
	if (t === 'vless') {
		parts.push(sec.transport || 'tcp');
		parts.push(sec.security || 'tls');
	} else if (t === 'trojan') {
		parts.push(sec.transport || 'tcp');
		parts.push('tls');
	} else if (t === 'hysteria2') {
		if (sec.obfs_type === 'salamander') parts.push('salamander');
		parts.push('tls');
	} else if (t === 'tuic') {
		if (sec.congestion_control) parts.push(sec.congestion_control);
		parts.push('tls');
	} else if (t === 'anytls') {
		parts.push('tls');
	} else if (t === 'http') {
		parts.push(sec.tls === '1' ? 'https' : 'http');
	} else if (t === 'socks') {
		parts.push('socks5');
	} else if (t === 'shadowsocks' && sec.method) {
		parts.push(sec.method);
	}
	return { endpoint, summary: parts.join(' · ') || '—' };
}

function shortUrl(url) {
	const s = String(url || '').trim();
	if (!s) return '—';
	try {
		const u = new URL(s);
		const p = u.pathname && u.pathname !== '/' ? u.pathname : '';
		const shown = u.host + (p.length > 24 ? p.slice(0, 24) + '…' : p);
		return shown;
	} catch (e) {
		return s.length > 40 ? s.slice(0, 40) + '…' : s;
	}
}

return view.extend({
	load() {
		return uci.load('mimogate');
	},

	render() {
		const m = new form.Map('mimogate');

		const uniqueLabel = (base, usedSet) => {
			let candidate = String(base || '').trim() || 'Node';
			if (RESERVED_NAMES.has(candidate.toLowerCase()))
				candidate += '-1';
			if (!usedSet.has(candidate)) {
				usedSet.add(candidate);
				return candidate;
			}
			let idx = 2;
			while (usedSet.has(`${candidate}-${idx}`))
				idx++;
			const next = `${candidate}-${idx}`;
			usedSet.add(next);
			return next;
		};

		const importBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': () => {
				const errEl = E('p', { 'style': 'color:#dc2626; white-space:pre-wrap; display:none' });
				const ta = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': 8,
					'placeholder': 'vless://...\nhy2://...\ntrojan://...\nss://...\ntuic://...\nanytls://...\nsocks5://...',
					'style': 'width:100%; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px'
				});
				ui.showModal(_('Import share links'), [
					E('p', {}, _('Paste one or more share links (one per line). Local parsing only; click Save & Apply after importing.')),
					ta,
					errEl,
					E('div', { 'class': 'right' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-positive',
							'click': async () => {
								const lines = String(ta.value || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
								if (!lines.length) {
									errEl.textContent = _('Paste at least one share link.');
									errEl.style.display = '';
									return;
								}
								const parsedNodes = [];
								const errors = [];
								lines.forEach((line, idx) => {
									try { parsedNodes.push(parseShareUri(line)); }
									catch (e) { errors.push(_('Line %d: %s').format(idx + 1, e.message)); }
								});
								if (errors.length) {
									errEl.textContent = errors.join('\n');
									errEl.style.display = '';
									return;
								}
								const usedLabels = new Set(uci.sections('mimogate', 'node').map(sec => String(sec.label || '').trim()).filter(Boolean));
								for (const node of parsedNodes) {
									node.label = uniqueLabel(node.label, usedLabels);
									const sid = uci.add('mimogate', 'node');
									for (const [ k, v ] of Object.entries(node))
										uci.set('mimogate', sid, k, v);
								}
								await uci.save();
								ui.hideModal();
								await m.render();
								ui.addNotification(null, E('p', _('Imported %d node(s). Click Save & Apply to save permanently.').format(parsedNodes.length)), 'info');
							}
						}, _('Import'))
					])
				]);
			}
		}, _('Import share links'));

		const initGrid = (type, title, desc, key, editTitle, defaultTitle) => {
			const sec = m.section(form.GridSection, type, title, desc);
			return Object.assign(sec, {
				anonymous: false, addremove: true, sortable: true, cloneable: true, nodescriptions: true,
				sectiontitle: (sid) => uci.get('mimogate', sid, key) || sid,
				modaltitle: (sid) => {
					const nm = uci.get('mimogate', sid, key) || sid;
					return nm ? editTitle.format(nm) : defaultTitle;
				}
			});
		};

		const addOpt = (sec, cls, name, title, cfg, desc) => {
			const opt = desc ? sec.option(cls, name, title, desc) : sec.option(cls, name, title);
			for (const k of [ 'modalonly', 'editable', 'rmempty', 'optional', 'retain', 'default', 'datatype', 'placeholder', 'password', 'ucioption', 'rows', 'monospace', 'forcewrite', 'load', 'write', 'remove', 'textvalue', 'validate' ]) {
				if (cfg?.[k] !== undefined) opt[k] = cfg[k];
			}
			for (const item of cfg?.values || [])
				Array.isArray(item) ? opt.value(item[0], item[1]) : opt.value(item);
			for (const d of cfg?.depends || [])
				Array.isArray(d) ? opt.depends(d[0], d[1]) : opt.depends(d);
			return opt;
		};

		// Section 1: Custom proxy nodes
		const s = initGrid('node', _('Custom nodes'),
			_('Defaults to the first node (drag to reorder), or switch to another node in the dashboard with persistence. When no custom proxy-groups are written in config.yaml, custom nodes form the "manual" select group and subscriptions form the "auto" url-test group under "main-out" (only custom nodes go directly into "main-out").'),
			'label', _('Edit node: %s'), _('Node configuration'));

		const origRenderContents = s.renderContents;
		s.renderContents = function(cfgsections, nodes) {
			const sectionEl = origRenderContents.call(this, cfgsections, nodes);
			importBtn.disabled = !!this.map?.readonly;
			sectionEl.querySelector('.cbi-section-create')?.append(' ', importBtn);
			return sectionEl;
		};

		const modal = (name, title, cfg, desc) => addOpt(s, cfg?.cls || form.Value, name, title, Object.assign({ modalonly: true }, cfg), desc);
		const secMin = (min, msg) => (sid, v) => {
			if (!sid || !String(v || '').trim()) return true;
			const m = String(v).trim().match(/^(\d+)[sS]?$/);
			return (m && +m[1] >= min) ? true : msg;
		};
		const positiveSec = secMin(1, _('Enter a positive number of seconds.'));

		modal('label', _('Name'), {
			rmempty: false, placeholder: _('My Node'), forcewrite: true,
			load: (sid) => uci.get('mimogate', sid, 'label') || sid,
			write: (sid, v) => { if (uci.get('mimogate', sid, 'label') !== v) uci.set('mimogate', sid, 'label', v); },
			validate: (sid, value) => {
				if (!sid) return true;
				const v = String(value || '').trim();
				if (!v) return _('Node name is required.');
				if (RESERVED_NAMES.has(v.toLowerCase()))
					return _('Reserved name cannot be used: %s').format(v);
				for (const other of uci.sections('mimogate', 'node')) {
					if (other['.name'] !== sid && String(other.label || '').trim() === v)
						return _('Duplicate proxy node name: %s').format(v);
				}
				return true;
			}
		});

		addOpt(s, form.ListValue, 'type', _('Protocol'), {
			rmempty: false, default: 'vless', values: Object.entries(PROTO_LABELS),
			textvalue: (sid) => {
				const t = (uci.get('mimogate', sid, 'type') || '').toLowerCase();
				return PROTO_LABELS[t] || t || '—';
			}
		});
		addOpt(s, form.DummyValue, '_endpoint', _('Server & port'), {
			modalonly: false, textvalue: (sid) => nodeSummary(uci.get('mimogate', sid)).endpoint
		});
		addOpt(s, form.DummyValue, '_summary', _('Transport / Security'), {
			modalonly: false, textvalue: (sid) => nodeSummary(uci.get('mimogate', sid)).summary
		});
		addOpt(s, form.Flag, 'enabled', _('Enable'), { modalonly: false, default: '1', rmempty: false, editable: true });

		const nonRaw = /^(hysteria2|vless|trojan|shadowsocks|tuic|anytls|socks|http)$/;
		const streamProto = /^(vless|trojan)$/;
		const vlessReality = [{ type: 'vless', security: 'reality' }];
		const tlsDeps = [
			[ 'type', /^(hysteria2|trojan|tuic|anytls)$/ ],
			{ type: 'vless', security: 'tls' }
		];

		modal('server', _('Server address'), { rmempty: false, datatype: 'host', depends: [[ 'type', nonRaw ]] });
		modal('server_port', _('Server port'), { rmempty: false, default: '443', datatype: 'port', placeholder: '443', depends: [[ 'type', nonRaw ]] });
		modal('uuid', _('UUID'), { rmempty: false, depends: [[ 'type', /^(vless|tuic)$/ ]] });
		modal('method', _('Encryption method'), { cls: form.ListValue, rmempty: false, default: '2022-blake3-aes-128-gcm', values: SS_METHODS, depends: [[ 'type', 'shadowsocks' ]] });
		modal('username', _('Username'), { optional: true, depends: [[ 'type', /^(socks|http)$/ ]] });
		modal('password', _('Password'), { password: true, ucioption: 'password', rmempty: false, retain: true, depends: [[ 'type', /^(hysteria2|trojan|shadowsocks|anytls)$/ ]] });
		modal('password_opt', _('Password'), { password: true, ucioption: 'password', optional: true, retain: true, depends: [[ 'type', /^(tuic|socks|http)$/ ]] });

		modal('flow', _('Flow'), {
			cls: form.ListValue, default: '',
			values: [[ '', _('None') ], [ 'xtls-rprx-vision', 'xtls-rprx-vision' ]],
			depends: [{ type: 'vless', transport: 'tcp', security: 'tls' }, { type: 'vless', transport: 'tcp', security: 'reality' }]
		});
		modal('packet_encoding', _('Packet encoding'), {
			cls: form.ListValue, default: '',
			values: [[ '', _('Default') ], [ 'xudp', 'xudp' ], [ 'packetaddr', 'packetaddr' ]],
			depends: [[ 'type', 'vless' ]]
		});

		modal('up_mbps', _('Upload bandwidth (Mbps)'), { datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]] });
		modal('down_mbps', _('Download bandwidth (Mbps)'), { datatype: 'uinteger', placeholder: '80', optional: true, depends: [[ 'type', 'hysteria2' ]] });
		modal('server_ports', _('Port hopping'), {
			placeholder: '20000-50000', optional: true, depends: [[ 'type', 'hysteria2' ]],
			validate: (sid, value) => {
				if (!sid || !String(value || '').trim()) return true;
				const parsed = parsePortHopSpec(value);
				return parsed === 'overlap' ? _('Port hopping ranges must not overlap or repeat ports.')
					: (parsed ? true : _('Enter ports or ranges (1-65535) separated by ASCII commas (,).'));
			}
		}, _('Optional UDP port range(s) for port hopping, e.g. 20000-50000 (comma-separated).'));
		modal('hop_interval', _('Hop interval (seconds)'), {
			placeholder: '30', optional: true, depends: [{ type: 'hysteria2', server_ports: /.+/ }],
			validate: secMin(5, _('Enter a duration of at least 5 seconds.'))
		}, _('Minimum 5 seconds.'));
		modal('obfs_type', _('Obfuscation'), { cls: form.ListValue, default: '', values: [[ '', _('None') ], [ 'salamander', 'Salamander' ]], depends: [[ 'type', 'hysteria2' ]] });
		modal('obfs_password', _('Obfuscation password'), { password: true, rmempty: false, depends: [{ type: 'hysteria2', obfs_type: 'salamander' }] });

		modal('congestion_control', _('Congestion control'), { cls: form.ListValue, default: 'bbr', values: [ 'cubic', 'bbr', 'new_reno' ], depends: [[ 'type', 'tuic' ]] });
		modal('udp_relay_mode', _('UDP relay mode'), { cls: form.ListValue, default: 'native', values: [ 'native', 'quic' ], depends: [[ 'type', 'tuic' ]] });
		modal('zero_rtt_handshake', _('Reduce RTT (0-RTT)'), { cls: form.Flag, default: '0', depends: [[ 'type', 'tuic' ]] });

		modal('idle_session_check_interval', _('Idle check interval (seconds)'), { placeholder: '30', optional: true, depends: [[ 'type', 'anytls' ]], validate: positiveSec });
		modal('idle_session_timeout', _('Idle session timeout (seconds)'), { placeholder: '30', optional: true, depends: [[ 'type', 'anytls' ]], validate: positiveSec });
		modal('min_idle_session', _('Min idle sessions'), { datatype: 'uinteger', placeholder: '0', optional: true, depends: [[ 'type', 'anytls' ]] });

		modal('transport', _('Transport'), {
			cls: form.ListValue, default: 'tcp',
			values: [[ 'tcp', 'TCP' ], [ 'ws', 'WebSocket' ], [ 'grpc', 'gRPC' ], [ 'httpupgrade', 'HTTPUpgrade' ]],
			depends: [[ 'type', streamProto ]]
		});
		for (const [ name, title, tr, cfg ] of [
			[ 'ws_path', _('WebSocket path'), 'ws', { placeholder: '/', optional: true } ],
			[ 'ws_host', _('WebSocket Host header'), 'ws', { optional: true } ],
			[ 'grpc_service_name', _('gRPC service name'), 'grpc', { optional: true } ],
			[ 'httpupgrade_path', _('HTTPUpgrade path'), 'httpupgrade', { placeholder: '/', optional: true } ],
			[ 'httpupgrade_host', _('HTTPUpgrade Host'), 'httpupgrade', { optional: true } ]
		]) {
			modal(name, title, Object.assign({ depends: [{ type: streamProto, transport: tr }] }, cfg));
		}

		modal('security', _('Transport security'), {
			cls: form.ListValue, default: 'tls',
			values: [[ 'none', _('None') ], [ 'tls', 'TLS' ], [ 'reality', 'Reality' ]],
			depends: [[ 'type', 'vless' ]]
		});
		modal('tls', _('Enable TLS'), { cls: form.Flag, default: '0', depends: [[ 'type', 'http' ]] });
		modal('tls_sni', _('TLS SNI (servername)'), {
			optional: true,
			depends: [ [ 'type', /^(hysteria2|trojan|tuic|anytls)$/ ], { type: 'vless', security: /^(tls|reality)$/ }, { type: 'http', tls: '1' } ]
		});
		modal('tls_insecure', _('Allow insecure TLS'), { cls: form.Flag, default: '0', depends: [ ...tlsDeps, { type: 'http', tls: '1' } ] });
		modal('tls_alpn', _('ALPN'), { optional: true, depends: tlsDeps }, _('Comma-separated ALPN list, e.g. h3 or h2,http/1.1.'));
		modal('utls_enabled', _('Enable uTLS'), {
			cls: form.Flag, default: '0',
			depends: [ [ 'type', /^(trojan|anytls)$/ ], { type: 'vless', security: 'tls' } ]
		});
		modal('utls_fingerprint', _('uTLS fingerprint'), {
			cls: form.ListValue, default: 'chrome', values: UTLS_FPS,
			depends: [
				{ type: 'vless', security: 'reality' },
				{ type: 'vless', security: 'tls', utls_enabled: '1' },
				{ type: 'trojan', utls_enabled: '1' },
				{ type: 'anytls', utls_enabled: '1' }
			]
		});

		modal('reality_public_key', _('Reality Public Key'), { rmempty: false, depends: vlessReality });
		modal('reality_short_id', _('Reality Short ID'), {
			optional: true, depends: vlessReality,
			validate: (sid, value) => {
				if (!sid || !String(value || '').trim()) return true;
				const v = String(value).trim();
				return (/^[0-9a-fA-F]{2,16}$/.test(v) && v.length % 2 === 0)
					? true : _('Enter even-length hex characters (2-16 chars).');
			}
		});
		modal('reality_support_x25519mlkem768', _('Support X25519MLKEM768'), {
			cls: form.Flag, default: '1', rmempty: false, depends: vlessReality
		}, _('Required by Xray-core v26.9.8+ REALITY servers (use chrome fingerprint). Disable only for older servers.'));
		modal('tcp_fast_open', _('TCP Fast Open'), {
			cls: form.Flag, default: '0', depends: [[ 'type', /^(vless|trojan|shadowsocks|anytls|socks|http)$/ ]]
		});

		modal('raw_yaml', _('Raw Proxy YAML / JSON'), {
			cls: form.TextValue, rmempty: false, rows: 14, monospace: true, depends: [[ 'type', 'raw' ]],
			validate: function(section_id, value) {
				if (!section_id || this.section.formvalue(section_id, 'type') !== 'raw') return true;
				const raw = String(value || '').trim();
				if (!raw) return true;
				if (raw.startsWith('{')) {
					try {
						const obj = JSON.parse(raw);
						if (!obj || typeof obj !== 'object' || Array.isArray(obj) || typeof obj.type !== 'string' || !obj.type.trim())
							return _('JSON must be an object with a valid "type" field.');
					} catch (e) {
						return _('Invalid JSON: %s').format(e.message);
					}
					return true;
				}
				if (/^(---|\.\.\.|%)/m.test(raw))
					return _('Raw proxy YAML must be a single mapping object.');
				if (!/^\s*(?:-\s+)?type:\s*\S+/m.test(raw))
					return _('Raw proxy YAML must include a valid "type" field.');
				return true;
			}
		}, _('Paste a single Mihomo proxy mapping (e.g. WireGuard or dialer-proxy node). "name" is overridden by the node Name above.'));

		// Section 2: Subscriptions (proxy-providers)
		const sub = initGrid('subscription', _('Subscriptions'),
			_('Managed natively by Mihomo proxy-providers; fetched on start and updated on schedule. When no custom proxy-groups are written in config.yaml, subscriptions form the "auto" url-test group under "main-out".'),
			'name', _('Edit subscription: %s'), _('Subscription configuration'));
		const origSubAdd = sub.handleAdd, newSubIds = new Set();
		sub.handleAdd = function(ev, name) {
			if (name && !uci.get('mimogate', name)) newSubIds.add(name);
			return origSubAdd.call(this, ev, name);
		};

		addOpt(sub, form.Value, 'name', _('Name'), {
			modalonly: true, rmempty: false, placeholder: 'airport', forcewrite: true,
			load: (sid) => uci.get('mimogate', sid, 'name') || sid,
			write: (sid, v) => { if (uci.get('mimogate', sid, 'name') !== v) uci.set('mimogate', sid, 'name', v); },
			validate: (sid, value) => {
				if (!sid) return true;
				const v = String(value || '').trim();
				if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(v))
					return _('Name must start with a letter/digit and contain only letters, digits, "_" or "-".');
				if (RESERVED_NAMES.has(v.toLowerCase()))
					return _('Reserved name cannot be used: %s').format(v);
				for (const other of uci.sections('mimogate', 'subscription')) {
					if (other['.name'] !== sid && String(other.name || '').trim() === v)
						return _('Duplicate subscription name: %s').format(v);
				}
				return true;
			}
		}, _('Provider identifier used in proxy-providers (letters, digits, "_" and "-").'));

		addOpt(sub, form.Value, 'url', _('Subscription URL'), {
			rmempty: false, placeholder: 'https://example.net/subscription',
			textvalue: (sid) => shortUrl(uci.get('mimogate', sid, 'url')),
			validate: (sid, value) => {
				if (!sid) return true;
				const v = String(value || '').trim();
				return (/^https?:\/\/\S+$/i.test(v) && !/^https?:\/\/example\.com(\/|$)/i.test(v))
					? true : _('Enter a valid HTTP(S) subscription URL.');
			}
		});

		addOpt(sub, form.Value, 'interval', _('Update interval (seconds)'), {
			default: '86400', datatype: 'uinteger', placeholder: '86400', rmempty: false,
			textvalue: (sid) => `${uci.get('mimogate', sid, 'interval') || '86400'}s`,
			validate: (sid, value) => {
				if (!sid) return true;
				const n = Number(String(value || '').trim());
				return (Number.isInteger(n) && n >= 60) ? true : _('Update interval must be at least 60 seconds.');
			}
		});

		addOpt(sub, form.ListValue, 'proxy', _('Pull via'), {
			default: 'DIRECT', rmempty: false,
			load: function(sid) {
				this.keylist = [];
				this.vallist = [];
				this.value('DIRECT', 'DIRECT');
				for (const n of uci.sections('mimogate', 'node')) {
					const lbl = String(n.label || '').trim();
					if (lbl && n.enabled !== '0')
						this.value(lbl, lbl);
				}
				const cur = uci.get('mimogate', sid, 'proxy');
				if (cur && cur !== 'DIRECT' && !this.keylist.includes(cur))
					this.value(cur, cur);
				return form.ListValue.prototype.load.call(this, sid);
			}
		}, _('Direct connection or an enabled manual node used to download this subscription.'));

		addOpt(sub, form.Flag, 'enabled', _('Enable'), { modalonly: false, default: '1', rmempty: false, editable: true });
		addOpt(sub, form.Value, 'ua', _('User-Agent'), { modalonly: true, optional: true, placeholder: 'clash.meta' },
			_('Optional HTTP User-Agent header when fetching this subscription (leave empty for Mihomo default).'));
		addOpt(sub, form.Value, 'exclude_filter', _('Exclude filter'), {
			modalonly: true, optional: true, placeholder: DEFAULT_EXCLUDE_FILTER, forcewrite: true,
			load: (sid) => uci.get('mimogate', sid, 'exclude_filter') ?? (newSubIds.has(sid) ? DEFAULT_EXCLUDE_FILTER : ''),
			write: (sid, v) => { newSubIds.delete(sid); if (uci.get('mimogate', sid, 'exclude_filter') !== v) uci.set('mimogate', sid, 'exclude_filter', v); },
			remove: (sid) => { newSubIds.delete(sid); uci.unset('mimogate', sid, 'exclude_filter'); }
		}, _('Optional regular expression to exclude matching nodes (e.g. info/status entries).'));
		addOpt(sub, form.Value, 'filter', _('Include filter'), { modalonly: true, optional: true },
			_('Optional regular expression to keep only matching nodes.'));

		const snapNodes = () => new Map(uci.sections('mimogate', 'node').map(n => [ n['.name'], JSON.stringify(Object.keys(n).filter(k => k[0] !== '.' && k !== 'enabled').sort().map(k => [ k, n[k] ])) ]));
		const nodeSnap = snapNodes();

		const validateAllSources = async () => {
			const nodes = uci.sections('mimogate', 'node');
			const subs = uci.sections('mimogate', 'subscription');
			const cfg = uci.get('mimogate', 'config') || {};
			const serviceEnabled = cfg.enabled === '1';

			const enabledNodeNames = new Set();
			for (const n of nodes) {
				if (n.enabled === '0') continue;
				const lbl = String(n.label || '').trim();
				if (!lbl) throw new Error(_('Node name is required.'));
				if (enabledNodeNames.has(lbl)) throw new Error(_('Duplicate proxy node name: %s').format(lbl));
				enabledNodeNames.add(lbl);
			}
			const enabledSubNames = new Set();
			for (const sb of subs) {
				if (sb.enabled === '0') continue;
				const nm = String(sb.name || '').trim();
				if (enabledSubNames.has(nm)) throw new Error(_('Duplicate subscription name: %s').format(nm));
				enabledSubNames.add(nm);
			}

			const hasEnabled = (enabledNodeNames.size + enabledSubNames.size) > 0;
			if (!hasEnabled && serviceEnabled)
				throw new Error(_('No enabled proxy nodes or subscriptions. Enable at least one on the Node management page.'));

			const cfgBase = {
				inbound_mode: cfg.inbound_mode || 'tun',
				panel_enabled: cfg.panel_enabled || '0',
				panel_port: cfg.panel_port || '9090',
				panel_secret: cfg.panel_secret || '',
				log_level: cfg.log_level || 'warning'
			};

			if (hasEnabled) {
				const res = await checkNodes(JSON.stringify(Object.assign({}, cfgBase, { nodes, subscriptions: subs })));
				if (!res?.ok)
					throw new Error(rpcError(res, _('Node validation failed.')));
			}

			// Also validate any newly edited disabled node alongside enabled sources
			const changes = (await uci.changes())?.mimogate || [];
			const changedIds = new Set(changes.filter(ch => ch?.[1] && ch[0] !== 'order' && !((ch[0] === 'set' || ch[0] === 'remove') && ch[2] === 'enabled')).map(ch => ch[1]));
			for (const [ sid, val ] of snapNodes()) if (nodeSnap.get(sid) !== val) changedIds.add(sid);
			const enabledNodes = nodes.filter(n => n.enabled !== '0');
			for (const n of nodes) {
				if (n.enabled === '0' && changedIds.has(n['.name'])) {
					let probeLabel = String(n.label || '').trim() || n['.name'];
					if (enabledNodeNames.has(probeLabel))
						probeLabel = `__mimogate_probe_${n['.name']}`;
					const probe = Object.assign({}, n, { enabled: '1', label: probeLabel });
					const res = await checkNodes(JSON.stringify(Object.assign({}, cfgBase, {
						nodes: enabledNodes.concat([ probe ]),
						subscriptions: subs
					})));
					if (!res?.ok)
						throw new Error('%s: %s'.format(n.label || n['.name'], rpcError(res, _('Node validation failed.'))));
				}
			}
		};

		this.handleSave = () => m.save(validateAllSources);
		this.handleSaveApply = async (ev, mode) => {
			await this.handleSave(ev);
			return ui.changes.apply(mode == '0');
		};

		return m.render();
	}
});
