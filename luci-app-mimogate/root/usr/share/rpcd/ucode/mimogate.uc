'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const bus = connect();
const core = '/usr/bin/mihomo';
const helper = '/usr/share/mimogate/config-helper.uc';
const apiHelper = '/usr/share/mimogate/mihomo-api.uc';
const init = '/etc/init.d/mimogate';
const directory = '/etc/mimogate';
const config = directory + '/config.yaml';
const cnCache = directory + '/cn.nft';
const cnBundled = '/usr/share/mimogate/cn.nft';
const template = '/usr/share/mimogate/config.default.yaml';
const maxSize = 48 * 1024;
let saving = false;

function failure(message, detail) {
	return { ok: false, message, detail };
}

function exec(command, params, done) {
	return bus.defer('file', 'exec', { command, params }, (code, result) => done(code == 0 ? result : null));
}

function readBundledCnDate() {
	const head = fs.readfile(cnBundled, 512);
	if (head == null)
		return null;
	for (let line in split(head, '\n')) {
		const m = match(line, /^#[ \t]*updated:[ \t]*([0-9]{4}-[0-9]{2}-[0-9]{2})/);
		if (m)
			return m[1];
	}
	return null;
}

function countEnabledSources(uci) {
	let nodes = 0;
	let subs = 0;
	uci.foreach('mimogate', 'node', sec => {
		if (sec?.enabled != '0')
			nodes++;
	});
	uci.foreach('mimogate', 'subscription', sec => {
		if (sec?.enabled != '0')
			subs++;
	});
	return { nodes, subs };
}

function formatValidationError(result) {
	const log = substr((result.stderr ?? '') + (result.stdout ?? ''), 0, 4096);
	const error = failure('Mihomo configuration validation failed.', replace(log, /\x1b\[[0-9;]*m/g, ''));
	error.invalid = true;
	return error;
}

function validateConfig(source, runtime, opts, done) {
	const params = [ helper, 'prepare' ];
	if (opts?.skeleton)
		push(params, '--skeleton');
	if (opts?.override) {
		push(params, '--override');
		push(params, opts.override);
	}
	push(params, source, runtime);

	return exec('/usr/bin/ucode', params, prep => {
		if (!prep)
			return done(failure('Could not run Mihomo validation, or validation timed out.'));
		if (prep.code != 0)
			return done(formatValidationError(prep));

		if (!exec(core, [ '-t', '-d', directory, '-f', runtime ], result => {
			if (!result)
				return done(failure('Could not run Mihomo validation, or validation timed out.'));
			if (result.code != 0 || index(result.stdout ?? '', ' test is successful') < 0)
				return done(formatValidationError(result));

			done(null);
		}))
			done(failure('Could not run Mihomo validation, or validation timed out.'));
	});
}

function status(request) {
	return bus.defer('service', 'list', { name: 'mimogate' }, (code, state) => {
		if (code != 0)
			return request.reply(failure('Could not read procd service status.'));

		const instance = state?.mimogate?.instances?.main;
		const cnStat = fs.stat(cnCache);
		const uci = cursor();
		const logLevel = uci.get('mimogate', 'config', 'log_level');
		const counts = countEnabledSources(uci);
		request.reply({
			ok: true,
			running: !!instance?.running,
			pid: instance?.running ? instance.pid : null,
			enabled: uci.get('mimogate', 'config', 'enabled') == '1',
			log_level: index([ 'error', 'warning', 'info', 'debug' ], logLevel) >= 0 ? logLevel : 'warning',
			panel_enabled: uci.get('mimogate', 'config', 'panel_enabled') == '1',
			configured: (counts.nodes + counts.subs) > 0,
			cn_cached: !!cnStat?.size,
			cn_mtime: cnStat?.size ? cnStat.mtime : null,
			cn_bundled_date: readBundledCnDate()
		});
	}) ?? failure('Could not read procd service status.');
}

function version(request) {
	if (!fs.access(core, 'x'))
		return { ok: true, version: '' };

	return exec(core, [ '-v' ], result => {
		request.reply(result?.code == 0
			? { ok: true, version: trim(result.stdout ?? '') }
			: failure('Could not read Mihomo version.'));
	}) ?? failure('Could not read Mihomo version.');
}

function readConfig(request) {
	const saved = !request.args.defaults && fs.stat(config) != null;
	const content = fs.readfile(saved ? config : template, maxSize + 1);

	if (content == null)
		return failure('Could not read the configuration file.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');

	return { ok: true, content };
}

function mkStaging(pattern, files) {
	const p = fs.popen('/bin/mktemp -d ' + pattern);
	const dir = p ? trim(p.read('line') ?? '') : '';
	if (!p || p.close() != 0 || !length(dir))
		return null;
	return {
		dir,
		cleanup: result => {
			for (let f in files) fs.unlink(dir + '/' + f);
			fs.rmdir(dir);
			saving = false;
			return result;
		}
	};
}

function validateInput(request, save) {
	const content = request.args.content;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(content) != 'string' || !length(trim(content)) || index(content, chr(0)) >= 0)
		return failure('Enter valid YAML text.');
	if (length(content) > maxSize)
		return failure('The configuration file exceeds the 48 KiB web editor limit.');
	if (!fs.access(core, 'x'))
		return failure('Mihomo core was not found.');

	if (!fs.stat(directory) && !fs.mkdir(directory, 0o700) && !fs.stat(directory))
		return failure('Could not create the configuration directory.');

	const st = mkStaging('/etc/mimogate/.stage.XXXXXX', [ 'runtime.yaml', 'config.yaml' ]);
	if (!st)
		return failure('Could not create a temporary directory.');

	const candidate = st.dir + '/config.yaml';
	const runtime = st.dir + '/runtime.yaml';
	if (fs.writefile(candidate, content) != length(content) || !fs.chmod(candidate, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(candidate, runtime, { skeleton: true }, error => {
		if (error)
			return request.reply(st.cleanup(error));

		if (save && !fs.rename(candidate, config))
			return request.reply(st.cleanup(failure('Could not save the configuration file.')));

		request.reply(st.cleanup(save ? { ok: true, content } : { ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run Mihomo validation, or validation timed out.'));
}

function checkNodes(request) {
	const payload = request.args.payload;
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(payload) != 'string' || !length(trim(payload)) || index(payload, chr(0)) >= 0)
		return failure('Invalid validation payload.');
	if (length(payload) > maxSize * 4)
		return failure('Validation payload exceeds size limit.');
	if (!fs.access(core, 'x'))
		return failure('Mihomo core was not found.');

	let parsed;
	try {
		parsed = json(payload);
	} catch (e) {
		return failure('Invalid validation payload.');
	}
	if (type(parsed) != 'object')
		return failure('Invalid validation payload.');

	const source = fs.stat(config)?.size ? config : template;
	if (!fs.stat(source)?.size)
		return failure('Could not read the configuration file.');

	const st = mkStaging('/tmp/.mimogate-check.XXXXXX', [ 'runtime.yaml', 'override.json' ]);
	if (!st)
		return failure('Could not create a temporary directory.');

	const overridePath = st.dir + '/override.json';
	const runtime = st.dir + '/runtime.yaml';
	if (fs.writefile(overridePath, payload) != length(payload) || !fs.chmod(overridePath, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const deferred = validateConfig(source, runtime, { override: overridePath, skeleton: !!parsed.skeleton }, error => {
		if (error)
			return request.reply(st.cleanup(error));
		request.reply(st.cleanup({ ok: true }));
	});
	return deferred ?? st.cleanup(failure('Could not run Mihomo validation, or validation timed out.'));
}

function setLogLevel(request) {
	const level = lc(trim('' + (request.args.level ?? '')));
	if (index([ 'error', 'warning', 'info', 'debug' ], level) < 0)
		return failure('Invalid log level.');

	const uci = cursor();
	uci.load('mimogate');
	uci.set('mimogate', 'config', 'log_level', level);
	if (!uci.commit('mimogate'))
		return failure('Could not save log level.');

	return bus.defer('service', 'list', { name: 'mimogate' }, (code, state) => {
		const running = code == 0 && !!state?.mimogate?.instances?.main?.running;
		if (!running)
			return request.reply({ ok: true, level, restarted: false });

		if (!exec(init, [ 'restart' ], result => {
			const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
			request.reply(result?.code == 0
				? { ok: true, level, restarted: true }
				: failure('Log level saved, but service restart failed.', substr(detail, 0, 4096)));
		}))
			request.reply(failure('Log level saved, but service restart failed.'));
	}) ?? { ok: true, level, restarted: false };
}

function connectionCheck(request) {
	const urls = {
		baidu: 'https://www.baidu.com',
		google: 'https://www.google.com/generate_204'
	};
	const url = urls[request.args.site];
	if (!url)
		return failure('Invalid test target.');

	const fetchBin = fs.access('/bin/uclient-fetch', 'x') ? '/bin/uclient-fetch' : '/usr/bin/uclient-fetch';
	return exec(fetchBin, [ '-q', '-T', '5', '-O', '/dev/null', url ], result => {
		request.reply({ ok: true, result: result?.code == 0 });
	}) ?? failure('Could not run connectivity check.');
}

function updateCn(request) {
	return exec(init, [ 'update_cn' ], result => {
		if (result?.code != 0)
			return request.reply(failure('Could not update the mainland China IP list.', trim(result?.stderr ?? '')));
		request.reply({ ok: true, unchanged: trim(result.stdout ?? '') == 'unchanged' });
	}) ?? failure('Could not update the mainland China IP list.');
}

function runApi(params, fallback, request) {
	return exec('/usr/bin/ucode', [ apiHelper, ...params ], result => {
		if (!result)
			return request.reply(failure(fallback));
		const out = trim(result.stdout ?? '');
		if (length(out)) {
			try {
				const parsed = json(out);
				if (type(parsed) == 'object')
					return request.reply(parsed);
			} catch (e) {}
		}
		request.reply(failure(fallback, substr(trim((result.stderr ?? '') + out), 0, 1024)));
	}) ?? failure(fallback);
}

function proxies(request) {
	return bus.defer('service', 'list', { name: 'mimogate' }, (code, state) => {
		if (code != 0)
			return request.reply(failure('Could not read procd service status.'));
		if (state?.mimogate?.instances?.main?.running) {
			if (!runApi([ 'proxies' ], 'Could not query Mihomo proxies.', request))
				request.reply(failure('Could not query Mihomo proxies.'));
			return;
		}
		const source = fs.stat(config)?.size ? config : template;
		if (!exec('/usr/bin/ucode', [ helper, 'preview', source ], r => {
			try {
				const out = json(trim(r?.stdout ?? ''));
				if (r?.code == 0 && type(out) == 'object')
					return request.reply(out);
			} catch (e) {}
			request.reply(failure('Could not load outbound preview.'));
		}))
			request.reply(failure('Could not load outbound preview.'));
	}) ?? failure('Could not read procd service status.');
}

function selectProxy(request) {
	const group = '' + (request.args.group ?? '');
	const name = '' + (request.args.name ?? '');
	if (!length(trim(group)) || !length(trim(name)))
		return failure('Proxy group and node name are required.');
	return runApi([ 'select', group, name ], 'Could not switch proxy node.', request);
}

function serviceAction(request) {
	const action = request.args.action;
	if (index([ 'start', 'stop', 'restart', 'clear_log', 'clear_mihomo_log' ], action) < 0)
		return failure('Invalid service action.');

	if (action == 'start' || action == 'restart') {
		if (!fs.access(core, 'x'))
			return failure('Mihomo core was not found.');
		const counts = countEnabledSources(cursor());
		if ((counts.nodes + counts.subs) == 0)
			return failure('Enable at least one proxy node or subscription on the Node management page first.');
	}

	return exec(init, [ action ], result => {
		const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
		request.reply(result?.code == 0 ? { ok: true } : failure('Service action failed.', substr(detail, 0, 4096)));
	}) ?? failure('Service action failed.');
}

return {
	mimogate: {
		status: { call: status },
		version: { call: version },
		proxies: { call: proxies },
		select_proxy: { args: { group: '', name: '' }, call: selectProxy },
		connection_check: { args: { site: '' }, call: connectionCheck },
		update_cn: { call: updateCn },
		read_config: { args: { defaults: false }, call: readConfig },
		check_config: { args: { content: '' }, call: request => validateInput(request, false) },
		save_config: { args: { content: '' }, call: request => validateInput(request, true) },
		check_nodes: { args: { payload: '' }, call: checkNodes },
		set_log_level: { args: { level: '' }, call: setLogLevel },
		service_action: { args: { action: '' }, call: serviceAction }
	}
};
