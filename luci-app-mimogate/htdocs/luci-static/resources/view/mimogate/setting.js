// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require dom';
'require form';
'require poll';
'require rpc';
'require uci';
'require ui';
'require view';
'require tools.firewall as fwtool';

const POLL_INTERVAL = 5;

const getStatus = rpc.declare({ object: 'mimogate', method: 'status', reject: true });
const getVersion = rpc.declare({ object: 'mimogate', method: 'version', reject: true });
const getProxies = rpc.declare({ object: 'mimogate', method: 'proxies', reject: true });
const selectProxy = rpc.declare({ object: 'mimogate', method: 'select_proxy', params: [ 'group', 'name' ], reject: true });
const getHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });
const getNetworkDevices = rpc.declare({ object: 'luci-rpc', method: 'getNetworkDevices', expect: { '': {} } });
const dumpInterfaces = rpc.declare({ object: 'network.interface', method: 'dump', expect: { interface: [] } });
const updateCn = rpc.declare({ object: 'mimogate', method: 'update_cn', reject: true });
const checkNodes = rpc.declare({ object: 'mimogate', method: 'check_nodes', params: [ 'payload' ], reject: true });

const STATUS_CSS = `
.mimogate-status-bar { display: flex; flex-wrap: wrap; gap: 8px 40px; padding: 10px 0; }
.mimogate-status-bar .k { font-size: 12px; color: #6b7280; }
.mimogate-status-bar .v { font-size: 14px; font-weight: bold; margin-top: 2px; }
html[data-darkmode="true"] .mimogate-status-bar .k,
html[data-darkmode="true"] .mimogate-text.muted { color: #9ca3af; }
.mimogate-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }
.mimogate-dot.success { background: #16a34a; }
.mimogate-dot.danger { background: #dc2626; }
.mimogate-dot.muted { background: #9ca3af; }
.mimogate-text.success { color: #16a34a; }
.mimogate-text.danger { color: #dc2626; }
.mimogate-text.muted { color: #6b7280; }
.mimogate-outbound-row { display: flex; align-items: center; gap: .5em; flex-wrap: wrap; }
`;

function formatMtime(epoch) {
	const d = new Date(epoch * 1000);
	const pad = (n) => String(n).padStart(2, '0');
	return '%d-%s-%s %s:%s'.format(d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate()), pad(d.getHours()), pad(d.getMinutes()));
}

function shortVersion(raw) {
	const line = (raw || '').split('\n')[0].trim();
	if (!line)
		return _('Not found');
	const m = line.match(/v\d+\.\d+\.\d+\S*/i);
	return m ? m[0] : line;
}

function rpcError(res, fallback) {
	const detail = typeof res?.detail === 'string' ? res.detail.trim() : '';
	return [ res?.message ? _(res.message) : fallback, detail ? _(detail) : '' ].filter(Boolean).join('\n');
}

function parseIp4Cidr(s) {
	const m = s.match(/^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?:\/([0-9]{1,2}))?$/);
	if (!m)
		return null;
	for (let i = 1; i <= 4; i++)
		if (+m[i] > 255) return null;
	if (m[5] != null && +m[5] > 32)
		return null;
	return m[5] != null ? s : s + '/32';
}

function parseIp6Cidr(s) {
	if (!s.includes(':'))
		return null;
	const parts = s.split('/');
	if (parts.length > 2)
		return null;
	const [ addr, pref ] = parts;
	if (pref != null && (!/^[0-9]{1,3}$/.test(pref) || +pref > 128))
		return null;
	if (!/^[0-9a-fA-F:]+$/.test(addr) || addr.includes(':::'))
		return null;
	const halves = addr.split('::');
	if (halves.length > 2)
		return null;
	let groups = 0;
	for (const h of halves) {
		if (!h) continue;
		for (const g of h.split(':')) {
			if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
			groups++;
		}
	}
	if ((halves.length === 1 && groups !== 8) || (halves.length === 2 && groups >= 8))
		return null;
	return (pref != null ? addr + '/' + pref : addr + '/128').toLowerCase();
}

function filterRouterHosts(hosts, devices) {
	const local = new Set();
	for (const d of Object.values(devices || {})) {
		if (d?.mac) local.add(d.mac.toUpperCase());
		for (const a of [ ...(d?.ipaddrs || []), ...(d?.ip6addrs || []) ])
			if (a?.address) local.add(a.address.toLowerCase());
	}
	return Object.fromEntries(Object.entries(hosts || {}).flatMap(([ mac, info ]) => {
		if (local.has(mac.toUpperCase())) return [];
		const ipaddrs = (info?.ipaddrs || []).filter(ip => !local.has(ip.toLowerCase()));
		const ip6addrs = (info?.ip6addrs || []).filter(ip => !local.has(ip.toLowerCase()));
		if ((info?.ipaddrs?.length || info?.ip6addrs?.length) && !ipaddrs.length && !ip6addrs.length) return [];
		return [[ mac, Object.assign({}, info, { ipaddrs, ip6addrs }) ]];
	}));
}

const BUILTIN_PROXIES = new Set([ 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE' ]);
const GROUP_TYPES = new Set([ 'Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay' ]);
const PROTO_LABELS = {
	vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks',
	ss: 'Shadowsocks', ssr: 'ShadowsocksR', hysteria2: 'Hysteria2', hysteria: 'Hysteria',
	tuic: 'TUIC', anytls: 'AnyTLS', socks5: 'SOCKS5', http: 'HTTP', wireguard: 'WireGuard'
};

function formatProto(t) {
	const s = String(t || '').trim();
	return PROTO_LABELS[s.toLowerCase()] || s;
}

function formatItemLabel(item) {
	if (item.now)
		return '%s (→ %s)'.format(item.name, item.now);
	if (item.type && !BUILTIN_PROXIES.has(String(item.name || '').toUpperCase()))
		return '%s [%s]'.format(item.name, formatProto(item.type));
	return item.name;
}

return view.extend({
	load() {
		return Promise.all([
			L.resolveDefault(getStatus(), null),
			L.resolveDefault(getVersion(), null),
			uci.load('mimogate'),
			L.resolveDefault(getHostHints(), {}),
			L.resolveDefault(getNetworkDevices(), {}),
			L.resolveDefault(dumpInterfaces(), []),
			L.resolveDefault(getProxies(), null)
		]);
	},

	render([ statusRes, verRes, , rawHosts, devices, ifaces, proxiesRes ]) {
		const hosts = filterRouterHosts(rawHosts, devices);
		const barStateEl = E('div', { 'class': 'v' }, '—');
		const barOutEl = E('div', { 'class': 'v' }, E('span', { 'class': 'mimogate-text muted' }, '—'));
		const barPanelEl = E('div', { 'class': 'v' }, '—');
		const barVerEl = E('div', { 'class': 'v' }, verRes?.ok ? shortVersion(verRes.version) : _('Unknown'));
		let cnStateText = '—';
		let cnStateEl = null;
		let cnUpdateBtn = null;
		let cnUpdating = false;
		let serviceState = statusRes?.ok ? (statusRes.running ? 'running' : 'stopped') : 'unknown';
		let proxyGroups = (serviceState === 'running' && proxiesRes?.ok && Array.isArray(proxiesRes.groups)) ? proxiesRes.groups : [];
		let stoppedPreview = (serviceState === 'stopped' && proxiesRes?.ok && proxiesRes.mode === 'preview') ? proxiesRes : null;
		let selectedGroup = proxyGroups[0]?.name || '';
		let outboundBusy = false;
		let groupSelectEl = null;
		let nodeSelectEl = null;
		let descEl = null;

		const setCnState = text => {
			cnStateText = text;
			if (cnStateEl)
				dom.content(cnStateEl, text);
		};

		const statusItem = (label, valEl) => E('div', {}, [
			E('div', { 'class': 'k' }, label),
			valEl
		]);

		const getActiveGroup = () => {
			if (!proxyGroups.length)
				return null;
			const found = proxyGroups.find(g => g.name === selectedGroup);
			if (found)
				return found;
			selectedGroup = proxyGroups[0].name;
			return proxyGroups[0];
		};

		const buildNodeOptions = (items) => {
			const groups = [];
			const manual = [];
			const providers = new Map();
			const builtins = [];
			for (const it of items || []) {
				if (GROUP_TYPES.has(it.type) || it.now)
					groups.push(it);
				else if (BUILTIN_PROXIES.has(String(it.name || '').toUpperCase()))
					builtins.push(it);
				else if (it.provider) {
					if (!providers.has(it.provider))
						providers.set(it.provider, []);
					providers.get(it.provider).push(it);
				} else {
					manual.push(it);
				}
			}
			const buckets = [];
			if (groups.length) buckets.push([ _('Auto / Groups'), groups ]);
			if (manual.length) buckets.push([ _('Custom nodes'), manual ]);
			for (const [ prov, list ] of providers.entries())
				buckets.push([ prov, list ]);
			if (builtins.length) buckets.push([ _('Built-in'), builtins ]);

			const makeOpt = it => E('option', { 'value': it.name }, formatItemLabel(it));
			return buckets.map(([ label, list ]) => E('optgroup', { 'label': label }, list.map(makeOpt)));
		};

		const getStoppedView = (pv) => {
			if (pv?.custom_groups)
				return [ _('Custom proxy groups'), '—', _('Custom proxy groups detected. Switch after start.') ];
			const nodes = uci.sections('mimogate', 'node').filter(sec => sec.enabled !== '0');
			const subs = uci.sections('mimogate', 'subscription').filter(sec => sec.enabled !== '0');
			const n = nodes.length, s = subs.length;
			if (!n && !s)
				return [ _('No nodes configured'), '—', [ _('Enable a node or subscription on '), E('a', { 'href': L.url('admin/services/mimogate/node') }, _('Node management')) ] ];
			const firstNode = n ? String(nodes[0].label || '').trim() : '';
			const firstSub = s ? String(subs[0].name || '').trim() : '';
			const lbl = (n === 1 && !s) ? (firstNode || '—')
				: n ? (firstNode ? 'auto → ' + firstNode : 'auto')
				: (s === 1 && firstSub) ? ('auto · ' + firstSub) : 'auto';
			return [ lbl, lbl, _('Service is not running (%d custom, %d sub). Switch after start.').format(n, s) ];
		};

		const renderOutbound = () => {
			const running = serviceState === 'running';
			const grp = running ? getActiveGroup() : null;
			const sv = serviceState === 'stopped' ? getStoppedView(stoppedPreview) : null;

			if (!running || !grp || !grp.now) {
				dom.content(barOutEl, E('span', { 'class': 'mimogate-text muted' }, sv ? sv[1] : '—'));
			} else {
				const label = grp.effective ? '%s → %s'.format(grp.now, grp.effective) : grp.now;
				dom.content(barOutEl, label);
			}

			if (!nodeSelectEl)
				return;

			const disabled = !running || !grp || outboundBusy;
			if (groupSelectEl) {
				groupSelectEl.style.display = (running && proxyGroups.length > 1) ? '' : 'none';
				groupSelectEl.disabled = disabled;
				if (running && document.activeElement !== groupSelectEl) {
					dom.content(groupSelectEl, proxyGroups.map(g => E('option', { 'value': g.name }, g.name)));
					if (grp)
						groupSelectEl.value = grp.name;
				}
			}

			nodeSelectEl.disabled = disabled;
			if (!running) {
				const text = sv ? sv[0] : _('Status unknown');
				dom.content(nodeSelectEl, E('option', { 'value': '' }, text));
				nodeSelectEl.title = text;
			} else if (document.activeElement !== nodeSelectEl) {
				nodeSelectEl.title = '';
				if (!grp || !grp.items?.length) {
					dom.content(nodeSelectEl, E('option', { 'value': '' }, _('No selectable outbound')));
				} else {
					dom.content(nodeSelectEl, buildNodeOptions(grp.items));
					nodeSelectEl.value = grp.now || '';
				}
			}

			if (descEl) {
				dom.content(descEl, running
					? _('Switch the active outbound node immediately without restarting Mihomo. Stays in sync with Dashboard.')
					: (sv ? sv[2] : _('Unable to read service status.')));
			}
		};

		const syncProxies = () => {
			if (serviceState === 'unknown') {
				proxyGroups = [];
				stoppedPreview = null;
				renderOutbound();
				return Promise.resolve();
			}
			const expectedState = serviceState;
			return L.resolveDefault(getProxies(), null).then(res => {
				if (serviceState !== expectedState)
					return;
				if (serviceState === 'running') {
					if (res?.ok && Array.isArray(res.groups))
						proxyGroups = res.groups;
					else if (res?.mode === 'preview')
						proxyGroups = [];
				} else if (serviceState === 'stopped') {
					proxyGroups = [];
					stoppedPreview = (res?.ok && res.mode === 'preview') ? res : null;
				}
				renderOutbound();
			});
		};

		const renderStatus = (st) => {
			if (st == null) {
				serviceState = 'unknown';
				dom.content(barStateEl, [
					E('span', { 'class': 'mimogate-dot muted' }),
					E('span', { 'class': 'mimogate-text muted' }, _('Unknown'))
				]);
				dom.content(barPanelEl, '—');
				setCnState('—');
				proxyGroups = [];
				stoppedPreview = null;
				renderOutbound();
				return;
			}
			serviceState = st.running ? 'running' : 'stopped';
			const cls = st.running ? 'success' : 'danger';
			const text = st.running ? _('Running') : _('Stopped');
			dom.content(barStateEl, [
				E('span', { 'class': 'mimogate-dot ' + cls }),
				E('span', { 'class': 'mimogate-text ' + cls }, text)
			]);
			dom.content(barPanelEl, E('span', {
				'class': 'mimogate-text ' + (st.panel_enabled ? 'success' : 'muted')
			}, st.panel_enabled ? _('Enabled') : _('Disabled')));
			const cnTime = st.cn_cached && st.cn_mtime ? formatMtime(st.cn_mtime) : '';
			const bundledLabel = st.cn_bundled_date
				? '%s · %s'.format(_('Bundled'), st.cn_bundled_date)
				: _('Bundled snapshot');
			setCnState(cnTime ? '%s · %s'.format(_('Cached'), cnTime) : bundledLabel);
			if (serviceState !== 'running') {
				proxyGroups = [];
				renderOutbound();
			}
		};

		const syncStatus = () => L.resolveDefault(getStatus(), null).then(st => {
			const prevState = serviceState;
			renderStatus(st?.ok ? st : null);
			if (serviceState === 'running' && !outboundBusy)
				return syncProxies();
			if (serviceState === 'stopped' && (prevState === 'running' || (prevState === 'unknown' && !stoppedPreview)))
				return syncProxies();
		});

		renderStatus(statusRes?.ok ? statusRes : null);
		renderOutbound();
		const initialStateMismatch =
			(serviceState === 'running' && proxiesRes?.mode === 'preview') ||
			(serviceState === 'stopped' && Array.isArray(proxiesRes?.groups));
		if (initialStateMismatch)
			syncProxies();

		const createOutboundWidget = () => {
			groupSelectEl = E('select', {
				'class': 'cbi-input-select',
				'style': 'display:none',
				'change': () => {
					selectedGroup = groupSelectEl.value;
					renderOutbound();
				}
			});
			nodeSelectEl = E('select', {
				'class': 'cbi-input-select',
				'change': async () => {
					const grp = getActiveGroup();
					const chosen = nodeSelectEl.value;
					if (serviceState !== 'running' || !grp || !chosen || chosen === grp.now)
						return;
					outboundBusy = true;
					renderOutbound();
					try {
						const res = await selectProxy(grp.name, chosen);
						if (!res?.ok)
							throw new Error(rpcError(res, _('Unable to switch outbound node.')));
						await syncProxies();
					}
					catch (e) {
						nodeSelectEl.blur();
						ui.addNotification(null, E('p', e.message), 'danger')
							.scrollIntoView({ block: 'nearest' });
					}
					finally {
						outboundBusy = false;
						renderOutbound();
					}
				}
			});
			descEl = E('div', { 'class': 'cbi-value-description' });
			renderOutbound();
			return E('div', {}, [
				E('div', { 'class': 'mimogate-outbound-row' }, [ groupSelectEl, nodeSelectEl ]),
				descEl
			]);
		};

		const createUpdateCnWidget = () => {
			cnUpdateBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': cnUpdating ? '' : null,
				'click': ui.createHandlerFn(this, async () => {
					cnUpdating = true;
					try {
						const res = await updateCn();
						if (!res?.ok)
							throw new Error(rpcError(res, _('Unable to update mainland China IP list.')));
						await syncStatus();
						ui.addNotification(null, E('p', res.unchanged
							? _('Mainland China IP list is already up to date.')
							: _('Mainland China IP list updated. Restart MimoGate to apply.')), 'info')
							.scrollIntoView({ block: 'nearest' });
					}
					catch (e) {
						ui.addNotification(null, E('p', e.message), 'danger')
							.scrollIntoView({ block: 'nearest' });
					}
					finally {
						cnUpdating = false;
						if (cnUpdateBtn)
							cnUpdateBtn.disabled = false;
					}
				})
			}, _('Update list'));
			cnStateEl = E('span', {}, cnStateText);
			return E('div', { 'style': 'display:flex; align-items:center; gap:.75em; flex-wrap:wrap' }, [ cnUpdateBtn, cnStateEl ]);
		};

		const m = new form.Map('mimogate', 'MimoGate', 'minimal LuCI app for Mihomo');
		const statusSection = E('div', { 'class': 'cbi-section' }, [
			E('style', [ STATUS_CSS ]),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'mimogate-status-bar' }, [
					statusItem(_('Running status'), barStateEl),
					statusItem(_('Panel'), barPanelEl),
					statusItem(_('Current outbound'), barOutEl),
					statusItem(_('Mihomo version'), barVerEl)
				])
			])
		]);
		const bar = m.section(form.NamedSection, '_status');
		bar.anonymous = true;
		bar.render = () => statusSection;

		const s = m.section(form.NamedSection, 'config', 'mimogate');
		s.tab('general', _('Basic settings'));
		s.tab('access', _('Access control'));

		let o;
		o = s.taboption('general', form.Flag, 'enabled', _('Proxy switch'),
			_('Enable MimoGate and start on boot.'));
		o.rmempty = false;

		o = s.taboption('general', form.DummyValue, '_outbound', _('Current outbound'));
		o.cfgvalue = createOutboundWidget;

		o = s.taboption('general', form.ListValue, 'inbound_mode', _('Inbound mode'),
			_('Select transparent proxy inbound mode.'));
		o.value('tproxy', 'TProxy');
		o.value('tun', 'TUN');
		o.default = 'tproxy';
		o.rmempty = false;

		const parsePortSpec = p => {
			const m = String(p || '').trim().match(/^(\d+)(?:-(\d+))?$/);
			if (!m) return null;
			const a = +m[1], b = m[2] != null ? +m[2] : a;
			if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
			return a === b ? String(a) : `${a}-${b}`;
		};
		o = s.taboption('general', form.Value, 'ports', _('Routing ports'),
			_('Specify ports or ranges (e.g. 1-65535) to proxy, separated by commas.'));
		o.rmempty = false;
		o.validate = (section_id, value) => {
			if (!section_id) return true;
			const parts = String(value || '').split(',');
			return parts.length && parts.every(parsePortSpec)
				? true : _('Enter ports or ranges (1-65535) separated by ASCII commas (,).');
		};
		o.write = (section_id, value) => {
			const ports = [ ...new Set(String(value || '').split(',').map(parsePortSpec).filter(Boolean)) ];
			uci.set('mimogate', section_id, 'ports', ports.join(', '));
		};

		o = s.taboption('general', form.Flag, 'panel_enabled', _('Dashboard'),
			_('Dashboard assets are downloaded automatically on first use.'));
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'panel_port', _('Listen port'));
		o.datatype = 'port';
		o.placeholder = '9090';
		o.rmempty = false;
		o.retain = true;
		o.depends('panel_enabled', '1');

		o = s.taboption('general', form.Value, 'panel_secret', _('Access secret'),
			_('Used to authenticate panel API access. It is recommended to set a custom secret instead of the default.'));
		o.password = true;
		o.retain = true;
		o.depends('panel_enabled', '1');

		o = s.taboption('general', form.Button, '_open_panel', _('Web UI'));
		o.inputstyle = 'action';
		o.inputtitle = _('Open', 'Dashboard');
		o.depends('panel_enabled', '1');
		o.onclick = function(ev, section_id) {
			const port = (this.section.formvalue(section_id, 'panel_port') || '9090').trim();
			window.open('http://' + location.hostname + ':' + port + '/ui/');
		};

		o = s.taboption('general', form.Flag, 'ipv6_support', _('IPv6 support'),
			_('Flexibly handle IPv6 traffic together with your configuration.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('general', form.Flag, 'quic_reject', _('Reject QUIC'),
			_('Rejects proxied QUIC (UDP 80/443) so applications fall back to TCP immediately. Direct traffic is unaffected.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('general', form.DummyValue, '_update_cn', _('Mainland China IP'),
			_('Updates are saved to cache and take effect the next time MimoGate starts.'));
		o.cfgvalue = createUpdateCnWidget;

		o = s.taboption('access', form.MultiValue, 'listen_interfaces', _('Listen interfaces'),
			_('Select LAN/VLAN interfaces to proxy.'));
		const seenDevs = new Set();
		for (const iface of ifaces || []) {
			const dev = iface?.l3_device || iface?.device;
			const name = iface?.interface || '';
			if (!dev || seenDevs.has(dev) || dev === 'lo' || dev === 'mimogate0' || dev === 'singgate0' ||
			    name === 'loopback' || /^wan/i.test(name) ||
			    (iface?.route || []).some(r => r?.mask === 0))
				continue;
			seenDevs.add(dev);
			const label = name ? '%s (%s)'.format(dev, name) : dev;
			if (name === 'lan')
				o.default = dev;
			o.value(dev, label);
		}
		o.optional = false;
		o.rmempty = false;

		o = s.taboption('access', form.ListValue, 'acl_mode', _('Control mode'),
			_('Control which LAN devices use Mihomo by MAC, IPv4, IPv6, or CIDR.'));
		o.value('all', _('All LAN devices'));
		o.value('bypass', _('Bypass listed devices'));
		o.value('proxy', _('Proxy listed devices only'));
		o.default = 'all';
		o.rmempty = false;

		o = fwtool.addMACOption(s, 'access', 'acl_mac', _('MAC addresses'), null, hosts || {});
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv4', _('IPv4 addresses'), null, 'ipv4', hosts || {}, true);
		o.datatype = 'or(ip4addr, cidr4)';
		o.modalonly = false;
		o.retain = true;
		o.depends('acl_mode', /^(bypass|proxy)$/);

		o = fwtool.addIPOption(s, 'access', 'acl_ipv6', _('IPv6 addresses'), null, 'ipv6', hosts || {}, true);
		o.datatype = 'or(ip6addr, cidr6)';
		o.modalonly = false;
		o.retain = true;
		o.depends({ 'acl_mode': /^(bypass|proxy)$/, 'ipv6_support': '1' });

		o = fwtool.addMACOption(s, 'access', 'global_clients', _('Global proxy clients'),
			_('Skip mainland bypass rules and force all public TCP/UDP traffic via proxy for listed devices (IPv4, IPv6, CIDR, or MAC; prefer IP/CIDR so Mihomo rules also bypass mainland routing). Leave empty to disable.'), hosts || {});
		o.datatype = 'or(macaddr, ip4addr, cidr4, ip6addr, cidr6)';
		o.modalonly = false;
		o.optional = true;
		o.placeholder = _('-- add MAC or IP --');

		this.handleSave = (ev) => {
			if (s.formvalue('config', 'acl_mode') === 'bypass') {
				const arr = (f) => { const v = s.formvalue('config', f); return Array.isArray(v) ? v : v ? [v] : []; };
				const norm = (v) => { const t = String(v || '').trim(); return parseIp4Cidr(t) || parseIp6Cidr(t) || t.toLowerCase(); };
				const blocked = new Set([ ...arr('acl_mac'), ...arr('acl_ipv4'), ...arr('acl_ipv6') ].map(norm).filter(Boolean));
				const conflict = arr('global_clients').find((v) => blocked.has(norm(v)));
				if (conflict)
					return Promise.reject(new Error(_('Conflicts with bypass list: %s').format(conflict)));
			}
			return m.save(async () => {
				if (uci.get('mimogate', 'config', 'enabled') !== '1')
					return;
				const nodes = uci.sections('mimogate', 'node');
				const subs = uci.sections('mimogate', 'subscription');
				const hasEnabled = nodes.some(n => n.enabled !== '0') || subs.some(sb => sb.enabled !== '0');
				if (!hasEnabled)
					throw new Error(_('Enable at least one proxy node or subscription on the Node management page first.'));
				const payload = JSON.stringify({
					inbound_mode: uci.get('mimogate', 'config', 'inbound_mode') || 'tproxy',
					panel_enabled: uci.get('mimogate', 'config', 'panel_enabled') || '0',
					panel_port: uci.get('mimogate', 'config', 'panel_port') || '9090',
					panel_secret: uci.get('mimogate', 'config', 'panel_secret') || '',
					log_level: uci.get('mimogate', 'config', 'log_level') || 'warning',
					nodes,
					subscriptions: subs
				});
				const chk = await checkNodes(payload);
				if (!chk?.ok)
					throw new Error(rpcError(chk, _('Configuration validation failed.')));
			});
		};

		poll.add(() => document.hidden ? Promise.resolve() : syncStatus(), POLL_INTERVAL);

		return m.render();
	}
});
