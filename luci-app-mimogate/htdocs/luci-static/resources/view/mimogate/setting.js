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
const getHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', expect: { '': {} } });
const getNetworkDevices = rpc.declare({ object: 'luci-rpc', method: 'getNetworkDevices', expect: { '': {} } });
const dumpInterfaces = rpc.declare({ object: 'network.interface', method: 'dump', expect: { interface: [] } });
const updateCn = rpc.declare({ object: 'mimogate', method: 'update_cn', reject: true });
const checkNodes = rpc.declare({ object: 'mimogate', method: 'check_nodes', params: [ 'payload' ], reject: true });

const STATUS_CSS = `
.mg-bar { display: flex; flex-wrap: wrap; gap: 8px 40px; padding: 10px 0; }
.mg-bar .k { font-size: 12px; opacity: .65; }
.mg-bar .v { font-size: 14px; font-weight: bold; margin-top: 2px; }
.mg-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; background: currentColor; }
.mg-ok { color: #16a34a; }
.mg-err { color: #dc2626; }
.mg-muted { opacity: .6; }
.mg-warns:empty { display: none; }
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
	const m = s.match(/^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})(?:\/(0|[1-9][0-9]?))?$/);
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

function expandIp6Key(cidr) {
	const [ addr = '', pref = '128' ] = cidr.toLowerCase().split('/');
	const [ l = '', r = '' ] = addr.split('::');
	const left = l ? l.split(':') : [], right = r ? r.split(':') : [];
	return [ ...left, ...Array(8 - left.length - right.length).fill('0'), ...right ].map(g => g.padStart(4, '0')).join(':') + '/' + +pref;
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

return view.extend({
	load() {
		return Promise.all([
			L.resolveDefault(getStatus(), null),
			L.resolveDefault(getVersion(), null),
			uci.load('mimogate'),
			L.resolveDefault(getHostHints(), {}),
			L.resolveDefault(getNetworkDevices(), {}),
			L.resolveDefault(dumpInterfaces(), [])
		]);
	},

	render([ statusRes, verRes, , rawHosts, devices, ifaces ]) {
		const hosts = filterRouterHosts(rawHosts, devices);
		const barStateEl = E('div', { 'class': 'v' }, '—');
		const barPanelEl = E('div', { 'class': 'v' }, '—');
		const barCnEl = E('div', { 'class': 'v' }, '—');
		const barVerEl = E('div', { 'class': 'v' }, verRes?.ok ? shortVersion(verRes.version) : _('Unknown'));
		const warnEl = E('div', { 'class': 'alert-message warning mg-warns' });
		let cnStateText = '—';
		let cnStateEl = null;
		let cnUpdateBtn = null;
		let cnUpdating = false;
		const setCnState = text => {
			cnStateText = text;
			if (cnStateEl)
				dom.content(cnStateEl, text);
		};

		const badge = (cls, text, dot = true) => E('span', { 'class': cls },
			dot ? [ E('span', { 'class': 'mg-dot' }), text ] : text);

		const statusItem = (label, valEl) => E('div', {}, [
			E('div', { 'class': 'k' }, label),
			valEl
		]);

		const renderStatus = (st) => {
			if (st == null) {
				dom.content(barStateEl, badge('mg-muted', _('Unknown')));
				dom.content(barPanelEl, '—');
				dom.content(barCnEl, '—');
				setCnState('—');
				dom.content(warnEl, '');
				return;
			}
			dom.content(barStateEl, badge(st.running ? 'mg-ok' : 'mg-err', st.running ? _('Running') : _('Stopped')));
			dom.content(barPanelEl, st.panel_enabled ? _('Enabled') : badge('mg-muted', _('Disabled'), false));
			const cnTime = st.cn_cached && st.cn_mtime ? formatMtime(st.cn_mtime) : '';
			const bundledLabel = st.cn_bundled_date
				? '%s · %s'.format(_('Bundled'), st.cn_bundled_date)
				: _('Bundled snapshot');
			dom.content(barCnEl, cnTime ? '%s · %s'.format(_('Cached'), cnTime.slice(5)) : bundledLabel);
			setCnState(cnTime ? '%s · %s'.format(_('Cached'), cnTime) : bundledLabel);

			const warnings = [];
			if (st.core_installed === false)
				warnings.push(_('Mihomo executable was not found at /usr/bin/mihomo.'));
			dom.content(warnEl, warnings.map(msg => E('p', {}, msg)));
		};

		const syncStatus = () => L.resolveDefault(getStatus(), null).then(st => renderStatus(st?.ok ? st : null));

		renderStatus(statusRes?.ok ? statusRes : null);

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
				E('div', { 'class': 'mg-bar' }, [
					statusItem(_('Running status'), barStateEl),
					statusItem(_('Panel'), barPanelEl),
					statusItem(_('Mainland China IP'), barCnEl),
					statusItem(_('Mihomo version'), barVerEl)
				]),
				warnEl
			])
		]);
		const bar = m.section(form.NamedSection, '_status');
		bar.anonymous = true;
		bar.render = () => statusSection;

		const s = m.section(form.NamedSection, 'config', 'mimogate');
		s.tab('general', _('Basic settings'));
		s.tab('access', _('Access control'));

		const addTabOpt = (tab, cls, name, title, cfg, desc) => {
			const opt = desc ? s.taboption(tab, cls, name, title, desc) : s.taboption(tab, cls, name, title);
			for (const k of [ 'rmempty', 'optional', 'retain', 'default', 'datatype', 'placeholder', 'password', 'inputstyle', 'inputtitle', 'onclick', 'cfgvalue', 'validate', 'write' ]) {
				if (cfg?.[k] !== undefined) opt[k] = cfg[k];
			}
			for (const item of cfg?.values || [])
				Array.isArray(item) ? opt.value(item[0], item[1]) : opt.value(item);
			for (const d of cfg?.depends || [])
				Array.isArray(d) ? opt.depends(d[0], d[1]) : opt.depends(d);
			return opt;
		};

		addTabOpt('general', form.Flag, 'enabled', _('Proxy switch'), { rmempty: false },
			_('Enable MimoGate and start on boot.'));
		addTabOpt('general', form.ListValue, 'inbound_mode', _('Inbound mode'), {
			default: 'tun', rmempty: false, values: [[ 'tun', 'TUN' ], [ 'tproxy', 'TProxy' ]]
		}, _('Select transparent proxy inbound mode.'));

		const parsePortSpec = p => {
			const m = String(p || '').trim().match(/^(\d+)(?:-(\d+))?$/);
			if (!m) return null;
			const a = +m[1], b = m[2] != null ? +m[2] : a;
			if (a < 1 || b < 1 || a > 65535 || b > 65535 || a > b) return null;
			return a === b ? String(a) : `${a}-${b}`;
		};
		addTabOpt('general', form.Value, 'ports', _('Routing ports'), {
			rmempty: false,
			validate: (section_id, value) => {
				if (!section_id) return true;
				const parts = String(value || '').split(',');
				return parts.length && parts.every(parsePortSpec)
					? true : _('Enter ports or ranges (1-65535) separated by ASCII commas (,).');
			},
			write: (section_id, value) => {
				const ports = [ ...new Set(String(value || '').split(',').map(parsePortSpec).filter(Boolean)) ];
				uci.set('mimogate', section_id, 'ports', ports.join(', '));
			}
		}, _('Specify ports or ranges (e.g. 1-65535) to proxy, separated by commas.'));

		addTabOpt('general', form.Flag, 'panel_enabled', _('Dashboard'), { rmempty: false },
			_('Dashboard assets are downloaded automatically on first use.'));
		addTabOpt('general', form.Value, 'panel_port', _('Listen port'), {
			datatype: 'range(1,65535)', default: '9090', placeholder: '9090', rmempty: false, retain: true,
			depends: [[ 'panel_enabled', '1' ]]
		});
		addTabOpt('general', form.Value, 'panel_secret', _('Access secret'), {
			password: true, retain: true, depends: [[ 'panel_enabled', '1' ]]
		}, _('Used to authenticate panel API access. It is recommended to set a custom secret instead of the default.'));
		addTabOpt('general', form.Button, '_open_panel', _('Web UI'), {
			inputstyle: 'action', inputtitle: _('Open', 'Dashboard'), depends: [[ 'panel_enabled', '1' ]],
			onclick: function(ev, section_id) {
				const port = (this.section.formvalue(section_id, 'panel_port') || '9090').trim();
				const host = location.hostname.includes(':') && !location.hostname.startsWith('[')
					? '[' + location.hostname + ']' : location.hostname;
				window.open('http://' + host + ':' + port + '/ui/', '_blank', 'noopener,noreferrer');
			}
		});
		addTabOpt('general', form.Flag, 'ipv6_support', _('IPv6 support'), { default: '1', rmempty: false },
			_('Flexibly handle IPv6 traffic together with your configuration.'));
		addTabOpt('general', form.Flag, 'quic_reject', _('Reject QUIC'), { default: '1', rmempty: false },
			_('Rejects proxied QUIC (UDP 80/443) so applications fall back to TCP immediately. Direct traffic is unaffected.'));
		addTabOpt('general', form.DummyValue, '_update_cn', _('Mainland China IP'), { cfgvalue: createUpdateCnWidget },
			_('Updates are saved to cache and take effect the next time MimoGate starts.'));

		const seenDevs = new Set();
		const lanValues = [];
		let lanDefault = null;
		for (const iface of ifaces || []) {
			const dev = iface?.l3_device || iface?.device;
			const name = iface?.interface || '';
			if (!dev || seenDevs.has(dev) || dev === 'lo' || dev === 'mimogate0' || dev === 'singgate0' ||
			    name === 'loopback' || /^wan/i.test(name) ||
			    (iface?.route || []).some(r => r?.mask === 0))
				continue;
			seenDevs.add(dev);
			if (name === 'lan')
				lanDefault = dev;
			lanValues.push([ dev, name ? '%s (%s)'.format(dev, name) : dev ]);
		}
		if (!seenDevs.size) {
			seenDevs.add('br-lan');
			lanValues.push([ 'br-lan', 'br-lan (lan)' ]);
			lanDefault = 'br-lan';
		}
		const savedLan = uci.get('mimogate', 'config', 'listen_interfaces');
		for (const raw of Array.isArray(savedLan) ? savedLan : (savedLan ? String(savedLan).split(/[\s,]+/) : [])) {
			const dev = String(raw || '').trim();
			if (dev && !seenDevs.has(dev)) {
				seenDevs.add(dev);
				lanValues.push([ dev, dev ]);
			}
		}
		addTabOpt('access', form.MultiValue, 'listen_interfaces', _('Listen interfaces'), {
			values: lanValues, default: lanDefault ?? undefined, optional: false, rmempty: false
		}, _('Select LAN/VLAN interfaces to proxy.'));

		addTabOpt('access', form.ListValue, 'acl_mode', _('Control mode'), {
			default: 'all', rmempty: false,
			values: [[ 'all', _('All LAN devices') ], [ 'bypass', _('Bypass listed devices') ], [ 'proxy', _('Proxy listed devices only') ]]
		}, _('Control which LAN devices use Mihomo by MAC, IPv4, IPv6, or CIDR.'));

		const aclDeps = [ 'acl_mode', /^(bypass|proxy)$/ ];
		const setAclOpt = (opt, datatype, dep) => {
			if (datatype) opt.datatype = datatype;
			opt.modalonly = false;
			opt.retain = true;
			Array.isArray(dep) ? opt.depends(dep[0], dep[1]) : opt.depends(dep);
		};
		setAclOpt(fwtool.addMACOption(s, 'access', 'acl_mac', _('MAC addresses'), null, hosts || {}), null, aclDeps);
		setAclOpt(fwtool.addIPOption(s, 'access', 'acl_ipv4', _('IPv4 addresses'), null, 'ipv4', hosts || {}, true), 'or(ip4addr, cidr4)', aclDeps);
		setAclOpt(fwtool.addIPOption(s, 'access', 'acl_ipv6', _('IPv6 addresses'), null, 'ipv6', hosts || {}, true), 'or(ip6addr, cidr6)', { 'acl_mode': /^(bypass|proxy)$/, 'ipv6_support': '1' });

		const gclOpt = fwtool.addMACOption(s, 'access', 'global_clients', _('Global proxy clients'),
			_('Skip mainland bypass rules and force all public TCP/UDP traffic via proxy for listed devices (IPv4, IPv6, CIDR, or MAC; prefer IP/CIDR so Mihomo rules also bypass mainland routing). Leave empty to disable.'), hosts || {});
		Object.assign(gclOpt, {
			datatype: 'or(macaddr, ip4addr, cidr4, ip6addr, cidr6)',
			modalonly: false, optional: true, placeholder: _('-- add MAC or IP --')
		});

		this.handleSave = (ev) => {
			if (s.formvalue('config', 'acl_mode') === 'bypass') {
				const arr = (f) => { const v = s.formvalue('config', f); return Array.isArray(v) ? v : v ? [v] : []; };
				const norm = (v) => { const t = String(v || '').trim(), v6 = parseIp6Cidr(t); return parseIp4Cidr(t) || (v6 ? expandIp6Key(v6) : t.toLowerCase()); };
				const blocked = new Set([ ...arr('acl_mac'), ...arr('acl_ipv4'), ...arr('acl_ipv6') ].map(norm).filter(Boolean));
				const conflict = arr('global_clients').find((v) => blocked.has(norm(v)));
				if (conflict)
					return Promise.reject(new Error(_('Conflicts with bypass list: %s').format(conflict)));
			}
			return m.save(async () => {
				const cfg = uci.get('mimogate', 'config') || {};
				if (cfg.enabled !== '1')
					return;
				const nodes = uci.sections('mimogate', 'node');
				const subs = uci.sections('mimogate', 'subscription');
				if (!nodes.some(n => n.enabled !== '0') && !subs.some(sb => sb.enabled !== '0'))
					throw new Error(_('Enable at least one proxy node or subscription on the Node management page first.'));
				const chk = await checkNodes(JSON.stringify({
					inbound_mode: cfg.inbound_mode || 'tun',
					panel_enabled: cfg.panel_enabled || '0',
					panel_port: cfg.panel_port || '9090',
					panel_secret: cfg.panel_secret || '',
					log_level: cfg.log_level || 'warning',
					ipv6_support: cfg.ipv6_support ?? '1',
					acl_mode: cfg.acl_mode || 'all',
					acl_mac: cfg.acl_mac || [],
					acl_ipv4: cfg.acl_ipv4 || [],
					acl_ipv6: cfg.acl_ipv6 || [],
					global_clients: cfg.global_clients || [],
					nodes,
					subscriptions: subs
				}));
				if (!chk?.ok)
					throw new Error(rpcError(chk, _('Configuration validation failed.')));
			});
		};

		poll.add(() => document.hidden ? Promise.resolve() : syncStatus(), POLL_INTERVAL);

		return m.render();
	}
});
