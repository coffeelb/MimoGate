'use strict';

import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const bus = connect();
const core = '/usr/bin/mihomo';
const helper = '/usr/share/mimogate/config-helper.uc';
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

function hasEnabledSource(uci) {
	let found = false;
	for (let secType in [ 'node', 'subscription' ]) {
		uci.foreach('mimogate', secType, sec => {
			if (sec?.enabled != '0')
				found = true;
		});
	}
	return found;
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
		request.reply({
			ok: true,
			running: !!instance?.running,
			pid: instance?.running ? instance.pid : null,
			enabled: uci.get('mimogate', 'config', 'enabled') == '1',
			log_level: index([ 'error', 'warning', 'info', 'debug' ], logLevel) >= 0 ? logLevel : 'warning',
			panel_enabled: uci.get('mimogate', 'config', 'panel_enabled') == '1',
			configured: hasEnabledSource(uci),
			core_installed: fs.access(core, 'x'),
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

function runStagedValidation(request, text, limit, invalidMsg, limitMsg, pattern, fileName, getConfig, onValid) {
	if (saving)
		return failure('Another configuration check is already in progress. Please try again shortly.');
	if (type(text) != 'string' || !length(trim(text)) || index(text, chr(0)) >= 0)
		return failure(invalidMsg);
	if (length(text) > limit)
		return failure(limitMsg);
	if (!fs.access(core, 'x'))
		return failure('Mihomo core was not found.');

	const cfg = getConfig();
	if (cfg.error)
		return cfg.error;

	const st = mkStaging(pattern, [ 'runtime.yaml', fileName ]);
	if (!st)
		return failure('Could not create a temporary directory.');

	const stagedPath = st.dir + '/' + fileName;
	const runtime = st.dir + '/runtime.yaml';
	if (fs.writefile(stagedPath, text) != length(text) || !fs.chmod(stagedPath, 0o600))
		return st.cleanup(failure('Could not write the temporary configuration file.'));

	saving = true;
	const source = cfg.source ?? stagedPath;
	const opts = cfg.override ? { override: stagedPath, skeleton: cfg.skeleton } : { skeleton: cfg.skeleton };
	const deferred = validateConfig(source, runtime, opts, error => {
		request.reply(st.cleanup(error ?? onValid(stagedPath)));
	});
	return deferred ?? st.cleanup(failure('Could not run Mihomo validation, or validation timed out.'));
}

function validateInput(request, save) {
	const content = request.args.content;
	return runStagedValidation(request, content, maxSize, 'Enter valid YAML text.',
		'The configuration file exceeds the 48 KiB web editor limit.',
		'/etc/mimogate/.stage.XXXXXX', 'config.yaml',
		() => (!fs.stat(directory) && !fs.mkdir(directory, 0o700))
			? { error: failure('Could not create the configuration directory.') }
			: { skeleton: true },
		candidate => {
			if (save && !fs.rename(candidate, config))
				return failure('Could not save the configuration file.');
			return save ? { ok: true, content } : { ok: true };
		});
}

function checkNodes(request) {
	const payload = request.args.payload;
	return runStagedValidation(request, payload, maxSize * 4, 'Invalid validation payload.',
		'Validation payload exceeds size limit.',
		'/tmp/.mimogate-check.XXXXXX', 'override.json',
		() => {
			let parsed;
			try {
				parsed = json(payload);
			} catch (e) {
				return { error: failure('Invalid validation payload.') };
			}
			if (type(parsed) != 'object')
				return { error: failure('Invalid validation payload.') };
			if (!fs.stat(directory) && !fs.mkdir(directory, 0o700))
				return { error: failure('Could not create the configuration directory.') };
			const source = fs.stat(config)?.size ? config : template;
			if (!fs.stat(source)?.size)
				return { error: failure('Could not read the configuration file.') };
			return { source, override: true, skeleton: !!parsed.skeleton };
		},
		() => ({ ok: true }));
}

function setLogLevel(request) {
	const level = lc(trim('' + (request.args.level ?? '')));
	if (index([ 'error', 'warning', 'info', 'debug' ], level) < 0)
		return failure('Invalid log level.');

	const saveDir = '/tmp/.mimogate-uci';
	fs.mkdir(saveDir, 0o700);
	const uci = cursor('/etc/config', saveDir);
	uci.load('mimogate');
	uci.set('mimogate', 'config', 'log_level', level);
	const ok = uci.commit('mimogate');
	fs.unlink(saveDir + '/mimogate');
	if (!ok)
		return failure('Could not save log level.');

	const restartErr = detail => ({ ok: false, message: 'Log level saved, but service restart failed.', detail, saved: true, level });

	return bus.defer('service', 'list', { name: 'mimogate' }, (code, state) => {
		const running = code == 0 && !!state?.mimogate?.instances?.main?.running;
		if (!running)
			return request.reply({ ok: true, level, restarted: false });

		if (!exec(init, [ 'restart' ], result => {
			const detail = trim((result?.stderr ?? '') + (result?.stdout ?? ''));
			request.reply(result?.code == 0
				? { ok: true, level, restarted: true }
				: restartErr(substr(detail, 0, 4096)));
		}))
			request.reply(restartErr());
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

	return exec('/bin/uclient-fetch', [ '-4', '-q', '-T', '5', '-O', '/dev/null', url ], result => {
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

function serviceAction(request) {
	const action = request.args.action;
	if (index([ 'start', 'stop', 'restart', 'clear_log', 'clear_mihomo_log' ], action) < 0)
		return failure('Invalid service action.');

	if (action == 'start' || action == 'restart') {
		if (!fs.access(core, 'x'))
			return failure('Mihomo core was not found.');
		if (!hasEnabledSource(cursor()))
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
