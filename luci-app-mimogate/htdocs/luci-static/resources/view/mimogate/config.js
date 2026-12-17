// Copyright (C) 2026 COFFEELB
// SPDX-License-Identifier: GPL-3.0-only

'use strict';
'require rpc';
'require ui';
'require view';

const readConfig = rpc.declare({
	object: 'mimogate', method: 'read_config', params: [ 'defaults' ], reject: true
});
const checkConfig = rpc.declare({
	object: 'mimogate', method: 'check_config', params: [ 'content' ], reject: true
});
const saveConfig = rpc.declare({
	object: 'mimogate', method: 'save_config', params: [ 'content' ], reject: true
});
const serviceAction = rpc.declare({
	object: 'mimogate', method: 'service_action', params: [ 'action' ], reject: true
});
const getStatus = rpc.declare({
	object: 'mimogate', method: 'status', reject: true
});

const SUBSCRIPTION_BLOCK = [
	'proxy-providers:',
	'  airport:',
	'    type: http',
	'    url: "https://example.com/subscription"',
	'    path: ./providers/airport.yaml',
	'    interval: 86400',
	'    proxy: DIRECT',
	'    exclude-filter: "(?i)剩余|到期|官网|流量|重置|过期"',
	'    health-check:',
	'      enable: true',
	'      url: https://www.gstatic.com/generate_204',
	'      interval: 300',
	'',
	'proxy-groups:',
	'  - name: main-out',
	'    type: select',
	'    proxies:',
	'      - auto',
	'    use:',
	'      - airport',
	'  - name: auto',
	'    type: url-test',
	'    use:',
	'      - airport',
	'    url: https://www.gstatic.com/generate_204',
	'    interval: 300',
	'    tolerance: 50',
	''
].join('\n');

function editorText(value) {
	const text = value.replace(/\r\n/g, '\n');
	const normalized = text.endsWith('\n') ? text : text + '\n';
	const encoder = new TextEncoder();

	if (encoder.encode(normalized).length > 48 * 1024 ||
	    encoder.encode(JSON.stringify(normalized)).length > 60 * 1024)
		throw new Error(_('The configuration exceeds the web editor size limit.'));

	return normalized;
}

function errorText(result) {
	const detail = typeof result?.detail === 'string' ? result.detail.trim() : '';
	return [ result?.message ? _(result.message) : _('Request failed.'), detail ? _(detail) : '' ].filter(Boolean).join('\n');
}

return view.extend({
	load() {
		return readConfig(false).catch(error => ({ ok: false, message: error.message }));
	},

	render(result) {
		let savedContent = result?.ok ? result.content : '';

		const editor = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': 30,
			'wrap': 'off',
			'spellcheck': 'false',
			'style': 'width:100%; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; line-height:1.45; tab-size:2'
		});
		editor.value = savedContent;

		let noticeEl = null;
		const clearNotice = () => {
			if (noticeEl?.parentNode)
				noticeEl.parentNode.removeChild(noticeEl);
			noticeEl = null;
		};
		const showResult = (ok, message) => {
			clearNotice();
			const body = ok
				? E('p', message)
				: E('pre', { 'style': 'white-space:pre-wrap; margin:0' }, message);
			noticeEl = ui.addNotification(null, body, ok ? 'info' : 'danger');
			window.scrollTo(0, 0);
			for (const el of [ document.getElementById('maincontent'), document.querySelector('.main-right') ]) {
				if (el)
					el.scrollTop = 0;
			}
			noticeEl.scrollIntoView({ block: 'nearest' });
		};

		if (!result?.ok)
			showResult(false, errorText(result));

		let busy = false;
		const guarded = (fn) => async () => {
			if (busy)
				return;

			busy = true;
			editor.readOnly = true;
			try {
				await fn();
			}
			catch (e) {
				showResult(false, e.message);
			}
			finally {
				editor.readOnly = false;
				busy = false;
			}
		};

		const loadTemplate = (subscription) => guarded(async () => {
			const defaults = await readConfig(true);

			if (!defaults?.ok)
				throw new Error(errorText(defaults));

			let content = defaults.content;
			if (subscription) {
				const pattern = /^proxies:\r?\n(?:[ \t]+.*\r?\n)*/m;
				if (!pattern.test(content))
					throw new Error(_('Could not build the subscription template.'));
				content = content.replace(pattern, SUBSCRIPTION_BLOCK);
			}

			editor.value = content;
			showResult(true, subscription ? _('Subscription template loaded.') : _('Default configuration loaded.'));
		});

		const check = guarded(async () => {
			const res = await checkConfig(editorText(editor.value));

			showResult(res?.ok, res?.ok ? _('Configuration is valid.') : errorText(res));
		});

		const save = (apply) => guarded(async () => {
			clearNotice();
			const text = editorText(editor.value);
			const res = await saveConfig(text);

			if (!res?.ok) {
				const prefix = res?.invalid ? _('Not saved: the configuration is invalid.') + '\n\n' : '';
				showResult(false, prefix + errorText(res));
				return;
			}

			const finalText = typeof res.content === 'string' ? res.content : text;
			savedContent = finalText;
			editor.value = finalText;
			if (!apply) {
				showResult(true, _('Contents have been saved.'));
				return;
			}

			try {
				const st = await getStatus();
				if (!st?.ok)
					throw new Error(errorText(st));
				const action = (st.running || st.pid) ? 'restart'
					: st.enabled ? 'start' : null;
				if (action) {
					const actionRes = await serviceAction(action);
					if (!actionRes?.ok)
						throw new Error(errorText(actionRes));
				}
			}
			catch (e) {
				throw new Error(_('Saved, but the service failed to restart:') + '\n' + e.message);
			}

			showResult(true, _('Configuration changes applied.'));
		});

		const reset = () => {
			if (busy)
				return;
			editor.value = savedContent;
			clearNotice();
		};

		this.handleSave = save(false);
		this.handleSaveApply = save(true);
		this.handleReset = reset;

		return E('div', { 'class': 'cbi-map' }, [
			E('div', { 'class': 'cbi-section' }, [
				E('h3', _('Configuration editor')),
				E('div', { 'class': 'cbi-section-descr' },
					_('Edit the Mihomo YAML configuration directly. Inbound mode and dashboard are configured on the Proxy settings page, and log level on the Status & logs page. Validated with "mihomo -t" before saving.')),
				E('div', { 'class': 'cbi-section-node', 'style': 'padding: 1em' }, [
					editor,
					E('div', { 'style': 'display:flex; gap:.5em; flex-wrap:wrap; margin-top:.75em' }, [
						E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, loadTemplate(false)) }, _('Load default config')),
						E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, loadTemplate(true)) }, _('Load subscription template')),
						E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, check) }, _('Check'))
					])
				])
			])
		]);
	}
});
