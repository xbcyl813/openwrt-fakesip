'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require ui';
'require network';

var CTL_BIN = '/usr/sbin/fakesip-ctl';
var PAYLOAD_DIR = '/etc/fakesip/payloads';
var MAX_PAYLOAD_BYTES = 1200;

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: { '': {} }
});

function parseUint32(val) {
	if (val === null || val === undefined) return NaN;
	var s = String(val).trim();
	if (s === '') return NaN;
	var n = /^0x[0-9a-fA-F]+$/.test(s) ? parseInt(s, 16) : (/^[0-9]+$/.test(s) ? parseInt(s, 10) : NaN);
	if (isNaN(n) || n < 0 || n > 0xffffffff) return NaN;
	return n >>> 0;
}

function uint8ArrayToBase64(bytes) {
	var bin = '';
	var chunkSize = 0x8000;
	for (var i = 0; i < bytes.length; i += chunkSize) {
		var sub = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
		bin += String.fromCharCode.apply(null, sub);
	}
	return btoa(bin);
}

function escapeHtml(str) {
	return String(str || '')
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;');
}

function getSizeRecommendHtml(proto) {
	if (proto === 'stun') {
		return '<div id="fakesip-size-recommend-hint" style="margin-top:6px;padding:8px 10px;background:#f8f9fa;border-left:3px solid #1976d2;border-radius:3px;font-size:12px;line-height:1.6;color:#333;">' +
			'<div><strong>' + escapeHtml(_('STUN Binding 风格推荐长度：')) + '</strong>' +
				'<span style="color:#1976d2;font-weight:bold;">28 ' + escapeHtml(_('字节')) + '</span>' +
				escapeHtml(_('（建议区间 20 ~ 64 字节，完整包含 20 字节 STUN 头部与 Magic Cookie）')) +
			'</div>' +
			'<div style="color:#555;margin-top:2px;"><strong>' + escapeHtml(_('多档位补充建议：')) + '</strong>' +
				escapeHtml(_('20 字节（最小完整 STUN 头部，发包开销最低）；28 ~ 64 字节（短扩展档位，模拟带少量属性或控制特征的 UDP 小包）。')) +
			'</div>' +
		'</div>';
	}

	return '<div id="fakesip-size-recommend-hint" style="margin-top:6px;padding:8px 10px;background:#f8f9fa;border-left:3px solid #2e7d32;border-radius:3px;font-size:12px;line-height:1.6;color:#333;">' +
		'<div><strong>' + escapeHtml(_('QUIC Initial 风格推荐长度：')) + '</strong>' +
			'<span style="color:#2e7d32;font-weight:bold;">1150 ' + escapeHtml(_('字节')) + '</span>' +
			escapeHtml(_('（建议区间 600 ~ 1200 字节，兼顾长包外形与 1200 字节安全余量）')) +
		'</div>' +
		'<div style="color:#555;margin-top:2px;"><strong>' + escapeHtml(_('多档位补充建议：')) + '</strong>' +
			escapeHtml(_('512 ~ 800 字节（中等长度载荷，适合对比发包开销）；1150 ~ 1200 字节（上限档位，贴近大尺寸初始握手段，不得超过 1200 字节）。')) +
		'</div>' +
	'</div>';
}

function getRuntimeStatus(enabledOverride) {
	var isEnabled = (String(
		enabledOverride !== undefined && enabledOverride !== null
			? enabledOverride
			: uci.get('fakesip', 'main', 'enabled')
	) === '1');

	return Promise.all([
		L.resolveDefault(callServiceList('fakesip'), {}),
		L.resolveDefault(fs.exec('/usr/sbin/nft', [ 'list', 'table', 'ip', 'fakesip' ]), { code: 1 }),
		L.resolveDefault(fs.exec('/usr/sbin/nft', [ 'list', 'table', 'ip6', 'fakesip' ]), { code: 1 }),
		L.resolveDefault(fs.exec('/bin/pidof', [ 'fakesip' ]), { code: 1 })
	]).then(function(res) {
		var svc = res[0];
		var procdRunning = false;
		try {
			var insts = svc && svc.fakesip && svc.fakesip.instances;
			if (insts) {
				Object.keys(insts).forEach(function(k) {
					if (insts[k] && insts[k].running) procdRunning = true;
				});
			}
		} catch (e) {}

		var pidStr = (res[3] && res[3].code === 0) ? (res[3].stdout || '').trim() : '';
		var hasProc = pidStr !== '';
		var running = isEnabled ? (procdRunning || hasProc) : false;

		return {
			running: running,
			orphanProc: !isEnabled && hasProc,
			nft4: res[1] && res[1].code === 0,
			nft6: res[2] && res[2].code === 0
		};
	});
}

function renderStatusHtml(st) {
	var s = st || { running: false, orphanProc: false, nft4: false, nft6: false };
	var badge = s.running
		? '<span style="color:#2e7d32;font-weight:bold;">● ' + _('运行中') + '</span>'
		: '<span style="color:#c62828;font-weight:bold;">● ' + _('已停止') + '</span>';
	var orphanHint = s.orphanProc
		? ' <span style="color:#ef6c00;font-weight:bold;">(' + _('检测到未托管残留进程') + ')</span>'
		: '';
	var fwInfo = ' | fw4 规则: IPv4 ' + (s.nft4 ? '✓' : '✗') + ' / IPv6 ' + (s.nft6 ? '✓' : '✗');
	return '<span id="fakesip-status-badge">' + badge + orphanHint + fwInfo + '</span>';
}

function applyStatusDom(st) {
	var el = document.getElementById('fakesip-status-badge');
	if (el && el.parentNode) {
		var wrap = document.createElement('span');
		wrap.innerHTML = renderStatusHtml(st);
		if (wrap.firstChild) {
			el.parentNode.replaceChild(wrap.firstChild, el);
		}
	}
}

function refreshStatusBadge(enabledOverride) {
	var loadUci = (enabledOverride === undefined || enabledOverride === null)
		? L.resolveDefault(uci.load('fakesip'), null)
		: Promise.resolve(null);

	return loadUci.then(function() {
		return getRuntimeStatus(enabledOverride);
	}).then(function(st) {
		applyStatusDom(st);
		return st;
	});
}

function pollStatusUntilSettled(expectRunning, attemptsLeft, enabledOverride) {
	return refreshStatusBadge(enabledOverride).then(function(st) {
		if (st.running === expectRunning || attemptsLeft <= 1) {
			return st;
		}
		return new Promise(function(resolve) {
			window.setTimeout(function() {
				pollStatusUntilSettled(expectRunning, attemptsLeft - 1, enabledOverride).then(resolve);
			}, 700);
		});
	});
}

function loadPayloadList() {
	return L.resolveDefault(fs.exec(CTL_BIN, [ 'list' ]), { code: 1, stdout: '' }).then(function(res) {
		var out = (res && res.code === 0 && res.stdout) ? res.stdout : '';
		var list = [];
		out.split(/\r?\n/).forEach(function(line) {
			var trimmed = line.trim();
			if (!trimmed) return;
			var parts = trimmed.split('|');
			if (parts.length >= 4) {
				var sz = parseInt(parts[2], 10) || 0;
				if (sz > 0 && sz <= MAX_PAYLOAD_BYTES) {
					list.push({
						name: parts[0],
						path: parts[1],
						size: sz,
						proto: parts[3]
					});
				}
			}
		});
		return list;
	});
}

function load24hLogs() {
	return L.resolveDefault(fs.exec('/usr/share/fakesip/log_trim.sh', [ 'trim' ]), {}).then(function() {
		return L.resolveDefault(fs.read('/tmp/fakesip.log'), '');
	});
}

function refreshLogViewer() {
	return load24hLogs().then(function(txt) {
		var ta = document.getElementById('fakesip-log-viewer');
		if (ta) {
			ta.value = (txt && txt.trim() !== '')
				? txt
				: _('暂无日志（请确认已在“基础设置”中开启“启用文件日志”）。');
		}
	});
}

return view.extend({
	load: function() {
		return uci.load('fakesip').then(function() {
			return Promise.all([
				Promise.resolve(true),
				network.getNetworks(),
				getRuntimeStatus(),
				load24hLogs(),
				loadPayloadList()
			]);
		});
	},

	render: function(data) {
		var networks = data[1] || [];
		var status = data[2] || { running: false, orphanProc: false, nft4: false, nft6: false };
		var logText = data[3] || '';
		var initialPayloads = data[4] || [];

		var m, s, o;

		m = new form.Map('fakesip', _('FakeSIP'),
			_('FakeSIP 通过 NFQUEUE 与原始套接字在连接初期发送伪装的 SIP INVITE/SDP 或自定义 UDP 报文（仅支持 OpenWrt fw4 / nftables）。'));

		/* 1. Top Status & Quick Action Bar */
		s = m.section(form.NamedSection, 'main', 'fakesip', _('运行状态与快捷操作'));
		s.anonymous = true;

		o = s.option(form.DummyValue, '_status', _('服务状态'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			return renderStatusHtml(status);
		};

		o = s.option(form.Button, '_reload', _('服务操作'));
		o.inputtitle = _('手动重启 / 重载服务');
		o.inputstyle = 'apply';
		o.onclick = function() {
			return fs.exec('/etc/init.d/fakesip', [ 'reload' ]).then(function() {
				return L.resolveDefault(uci.load('fakesip'), null);
			}).then(function() {
				var expectRun = (String(uci.get('fakesip', 'main', 'enabled')) === '1');
				ui.addNotification(null, E('p', _('FakeSIP 服务与防火墙规则已重载。')), 'info');
				return Promise.all([
					pollStatusUntilSettled(expectRun, 6, expectRun ? '1' : '0'),
					refreshLogViewer()
				]);
			}).catch(function(err) {
				ui.addNotification(null, E('p', _('重载失败: ') + err.message), 'error');
			});
		};

		/* 2. Tabbed Configuration */
		s = m.section(form.NamedSection, 'main', 'fakesip');
		s.anonymous = true;

		s.tab('basic', _('基础设置'));
		s.tab('presets', _('载荷管理'));
		s.tab('advanced', _('高级设置'));
		s.tab('logs', _('日志查看（24小时）'));

		/* TAB 1: 基础设置 */
		var enabledOpt = s.taboption('basic', form.Flag, 'enabled', _('启用 FakeSIP'),
			_('开启后由 procd 后台托管运行，并在 WAN 重拨或防火墙重载时自动刷新规则；关闭后停止进程并清理防火墙规则。'));
		enabledOpt.default = '0';
		enabledOpt.rmempty = false;

		var ifaceOpt = s.taboption('basic', form.MultiValue, 'iface', _('目标网络接口'),
			_('启用插件时必须至少勾选一个目标网络接口（一般勾选 wan 或单网口环境的 lan，支持多选）。'));
		networks.forEach(function(net) {
			var name = net.getName();
			if (name && name !== 'loopback') {
				var dev = net.getL3Device() || net.getDevice();
				var devName = dev ? dev.getName() : '';
				var label = devName && devName !== name ? (name + ' (' + devName + ')') : name;
				ifaceOpt.value(name, label);
			}
		});
		ifaceOpt.default = 'wan';
		ifaceOpt.rmempty = false;
		ifaceOpt.validate = function(section_id, value) {
			var en = enabledOpt ? enabledOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'enabled');
			var arr = Array.isArray(value) ? value : (value ? [ value ] : []);
			if ((en === '1' || en === true) && arr.length === 0) {
				return _('启用 FakeSIP 时必须至少选择一个目标网络接口');
			}
			return true;
		};

		o = s.taboption('basic', form.ListValue, 'ip_mode', _('协议栈版本'),
			_('选择处理 IPv4、IPv6 或同时处理双栈 UDP 流量。'));
		o.value('dual', _('双栈 (IPv4 + IPv6)'));
		o.value('ipv4', _('仅 IPv4 (-4)'));
		o.value('ipv6', _('仅 IPv6 (-6)'));
		o.default = 'dual';
		o.rmempty = false;

		o = s.taboption('basic', form.ListValue, 'direction', _('抓包与伪装方向'),
			_('控制对入站、出站或双向连接触发伪装发包。'));
		o.value('both', _('双向（入站 + 出站）'));
		o.value('outbound', _('仅出站 (-1)'));
		o.value('inbound', _('仅入站 (-0)'));
		o.default = 'both';
		o.rmempty = false;

		var bypassLanOpt = s.taboption('basic', form.Flag, 'bypass_lan', _('跳过内网与组播地址'),
			_('默认开启。启用后通过 nftables 防火墙规则绕过私有网段、环回、链路本地、广播及组播 UDP 流量，减少内网噪音与无关伪造。'));
		bypassLanOpt.default = '1';
		bypassLanOpt.rmempty = false;

		var payloadModeOpt = s.taboption('basic', form.ListValue, 'payload_mode', _('伪装负载方式'),
			_('SIP 伪装使用 sip: 开头的 URI 构造 INVITE/SDP 报文；自定义二进制文件使用 -b 读取原始 UDP 载荷文件（1 ~ 1200 字节）。'));
		payloadModeOpt.value('sip', _('SIP 协议 URI 伪装 (-u)'));
		payloadModeOpt.value('custom', _('自定义二进制文件 (-b)'));
		payloadModeOpt.default = 'sip';
		payloadModeOpt.rmempty = false;

		var sipUriOpt = s.taboption('basic', form.Value, 'sip_uri', _('当前使用的 SIP URI'),
			_('格式为 sip:user@domain（非 http 网址）。留空则由程序自动随机生成 sip:user@203.0.113.x；也可从下方预设列表快速选择。'));
		sipUriOpt.depends('payload_mode', 'sip');
		sipUriOpt.placeholder = _('留空自动随机生成，例如 sip:742918365@voip.qq.com');
		sipUriOpt.value('', _('（留空：程序内置随机生成 sip:user@203.0.113.x）'));
		var presets = uci.get('fakesip', 'main', 'sip_preset') || [];
		if (Array.isArray(presets)) {
			presets.forEach(function(item) {
				if (item) sipUriOpt.value(item, item);
			});
		}

		var customFileOpt = s.taboption('basic', form.Value, 'custom_file', _('当前使用的自定义二进制文件路径'),
			_('可直接从“载荷管理”列表一键选用生成的 .bin 文件，或手动填写路由器上的绝对路径（1 ~ 1200 字节）。'));
		customFileOpt.depends('payload_mode', 'custom');
		customFileOpt.placeholder = '/etc/fakesip/payloads/preset_quic_1150b.bin';
		customFileOpt.validate = function(section_id, value) {
			var en = enabledOpt ? enabledOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'enabled');
			var mode = payloadModeOpt ? payloadModeOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'payload_mode');
			var v = String(value || '').trim();
			if ((en === '1' || en === true) && mode === 'custom' && v === '') {
				return _('启用自定义二进制文件模式时，必须指定有效的二进制文件路径');
			}
			return true;
		};

		var uploadCustomOpt = s.taboption('basic', form.Button, '_upload_custom_file', _('上传自定义二进制文件'));
		uploadCustomOpt.depends('payload_mode', 'custom');
		uploadCustomOpt.inputtitle = _('选择并上传文件');
		uploadCustomOpt.inputstyle = 'action';
		uploadCustomOpt.onclick = function(ev, section_id) {
			return new Promise(function(resolve) {
				var fileInput = document.createElement('input');
				fileInput.type = 'file';
				fileInput.accept = '*/*';
				fileInput.onchange = function() {
					var file = fileInput.files && fileInput.files[0];
					if (!file) { resolve(); return; }
					if (file.size === 0) {
						ui.addNotification(null, E('p', _('所选文件为空，请选择非空二进制文件。')), 'error');
						resolve();
						return;
					}
					if (file.size > MAX_PAYLOAD_BYTES) {
						ui.addNotification(null, E('p', _('文件大小超出上限（最大 1200 字节，当前 %d 字节）。'.format(file.size))), 'error');
						resolve();
						return;
					}

					var reader = new FileReader();
					reader.onload = function() {
						var bytes = new Uint8Array(reader.result);
						var b64 = uint8ArrayToBase64(bytes);
						var safeName = (file.name || 'custom_payload.bin').replace(/[^a-zA-Z0-9._-]/g, '_');
						if (!safeName) safeName = 'custom_payload.bin';
						if (!/\.bin$/i.test(safeName)) safeName = safeName + '.bin';
						var destPath = PAYLOAD_DIR + '/' + safeName;

						fs.exec('/bin/mkdir', [ '-p', PAYLOAD_DIR ]).then(function() {
							return fs.write(destPath, b64, true);
						}).then(function() {
							var uiel = customFileOpt.getUIElement(section_id);
							if (uiel && typeof uiel.setValue === 'function') {
								uiel.setValue(destPath);
							}
							var inputEl = document.getElementById(customFileOpt.cbid(section_id));
							if (inputEl) {
								inputEl.value = destPath;
								inputEl.dispatchEvent(new Event('change', { bubbles: true }));
							}
							ui.addNotification(null, E('p', _('已上传自定义二进制文件至 %s（%d 字节），点击下方“保存并应用”即可生效。').format(destPath, bytes.length)), 'info');
							return renderPayloadTable();
						}).catch(function(err) {
							ui.addNotification(null, E('p', _('上传失败: ') + (err && err.message ? err.message : String(err))), 'error');
						}).finally(resolve);
					};
					reader.onerror = function() {
						ui.addNotification(null, E('p', _('读取本地文件失败。')), 'error');
						resolve();
					};
					reader.readAsArrayBuffer(file);
				};
				fileInput.click();
			});
		};

		o = s.taboption('basic', form.Flag, 'enable_log', _('启用文件日志'),
			_('默认关闭以节省内存与开销。开启后写入 /tmp/fakesip.log，且仅保留最近 24 小时内的日志记录。'));
		o.default = '0';
		o.rmempty = false;

		var silentOpt = s.taboption('basic', form.Flag, 'silent', _('静默模式 (-s)'),
			_('开启后抑制常规信息日志，仅输出错误日志，适合高并发 UDP 场景。'));
		silentOpt.depends('enable_log', '1');
		silentOpt.default = '0';
		silentOpt.rmempty = false;

		/* TAB 2: 载荷管理（本地模板生成 + 列表 + SIP 预设） */
		var genProtoOpt = s.taboption('presets', form.ListValue, '_gen_proto', _('模板协议类型'),
			_('选择在本地直接生成的二进制载荷模板类型（不依赖外部 UDP 探测回包，生成大小严格控制在 1 ~ 1200 字节内）。'));
		genProtoOpt.value('quic', _('QUIC Initial 风格模板（默认 1150 字节）'));
		genProtoOpt.value('stun', _('STUN Binding 风格模板（默认 28 字节）'));
		genProtoOpt.default = 'quic';
		genProtoOpt.rmempty = false;

		var genSizeOpt = s.taboption('presets', form.Value, '_gen_size', _('生成字节数（1 ~ 1200）'),
			_('留空则使用所选协议默认值（QUIC 默认 1150 字节，STUN 默认 28 字节）；最大不得超过 1200 字节。'));
		genSizeOpt.datatype = 'range(1,1200)';
		genSizeOpt.default = '1150';
		genSizeOpt.placeholder = '1150';

		var sizeRecommendOpt = s.taboption('presets', form.DummyValue, '_size_recommend_info', _('推荐长度与多档位建议'));
		sizeRecommendOpt.rawhtml = true;
		sizeRecommendOpt.cfgvalue = function() {
			return getSizeRecommendHtml('quic');
		};

		function updateGeneratorRecommendation(section_id, selectedProto) {
			var proto = (selectedProto === 'stun') ? 'stun' : 'quic';
			var defVal = (proto === 'stun') ? '28' : '1150';

			var uiel = genSizeOpt.getUIElement(section_id);
			var inputEl = document.getElementById('widget.' + genSizeOpt.cbid(section_id)) ||
				document.getElementById(genSizeOpt.cbid(section_id));
			if (inputEl && inputEl.tagName !== 'INPUT') {
				inputEl = inputEl.querySelector('input') || inputEl;
			}

			if (inputEl && 'placeholder' in inputEl) {
				inputEl.placeholder = defVal;
			}

			if (uiel && typeof uiel.setValue === 'function') {
				uiel.setValue(defVal);
			} else if (inputEl) {
				inputEl.value = defVal;
			}

			var hintEl = document.getElementById('fakesip-size-recommend-hint');
			if (hintEl && hintEl.parentNode) {
				var wrap = document.createElement('div');
				wrap.innerHTML = getSizeRecommendHtml(proto);
				if (wrap.firstChild) {
					hintEl.parentNode.replaceChild(wrap.firstChild, hintEl);
				}
			}
		}

		genProtoOpt.onchange = function(ev, section_id, value) {
			var protoUi = genProtoOpt.getUIElement(section_id);
			var selectEl = document.getElementById('widget.' + genProtoOpt.cbid(section_id)) ||
				(ev && ev.target ? ev.target : null);
			var selected = '';
			if (protoUi && typeof protoUi.getValue === 'function') {
				selected = String(protoUi.getValue() || '');
			} else if (selectEl && selectEl.value) {
				selected = String(selectEl.value);
			} else {
				selected = String(value || 'quic');
			}
			updateGeneratorRecommendation(section_id, selected);
		};

		var genBtnOpt = s.taboption('presets', form.Button, '_do_generate', _('生成二进制载荷'));
		genBtnOpt.inputtitle = _('本地生成');
		genBtnOpt.inputstyle = 'apply';
		genBtnOpt.onclick = function(ev, section_id) {
			var protoVal = genProtoOpt ? String(genProtoOpt.formvalue(section_id) || 'quic') : 'quic';
			var rawSize = genSizeOpt ? String(genSizeOpt.formvalue(section_id) || '').trim() : '';
			var args = [ 'generate', protoVal ];

			if (rawSize !== '') {
				var parsedSize = parseInt(rawSize, 10);
				if (isNaN(parsedSize) || parsedSize < 1 || parsedSize > MAX_PAYLOAD_BYTES) {
					ui.addNotification(null, E('p', _('载荷字节数必须在 1 ~ 1200 之间。')), 'error');
					return Promise.resolve();
				}
				args.push(String(parsedSize));
			}

			ui.showModal(_('正在生成本地二进制 Payload'), [
				E('p', _('正在生成 %s 模板载荷文件，请稍候...').format(protoVal.toUpperCase()))
			]);

			return fs.exec(CTL_BIN, args).then(function(res) {
				ui.hideModal();
				var out = (res && res.stdout) ? res.stdout.trim() : '';
				var errOut = (res && res.stderr) ? res.stderr.trim() : '';

				if (!res || res.code !== 0 || out.indexOf('OK|') !== 0) {
					ui.addNotification(null, E('p', _('生成失败：%s').format(errOut || out || _('未知错误'))), 'error');
					return;
				}

				var parts = out.split('|');
				var savedPath = parts[1] || '';
				var savedBytes = parts[2] || '?';
				var savedProto = (parts[3] || protoVal).toUpperCase();

				ui.addNotification(null, E('p',
					_('生成成功！模板类型: %s，大小: %s 字节，已保存至 %s').format(savedProto, savedBytes, savedPath)
				), 'info');

				return renderPayloadTable();
			}).catch(function(err) {
				ui.hideModal();
				ui.addNotification(null, E('p', _('生成执行异常: ') + (err && err.message ? err.message : String(err))), 'error');
			});
		};

		var payloadListOpt = s.taboption('presets', form.DummyValue, '_payload_list_view', _('可用二进制 Payload 列表'));
		payloadListOpt.rawhtml = true;

		function buildPayloadTableHtml(items) {
			var activeMode = uci.get('fakesip', 'main', 'payload_mode') || 'sip';
			var activeFile = String(uci.get('fakesip', 'main', 'custom_file') || '').trim();

			if (!items || items.length === 0) {
				return '<div id="fakesip-payload-list-wrap" style="padding:10px;border:1px solid #ddd;border-radius:4px;color:#666;">' +
					escapeHtml(_('暂无二进制 Payload 文件，请在上方选择模板类型并点击“本地生成”（或通过“基础设置”上传 .bin 文件）。')) +
					'</div>';
			}

			var rows = items.map(function(it) {
				var isCurrent = (activeMode === 'custom' && activeFile === it.path);
				var badge = isCurrent
					? ' <span style="background:#2e7d32;color:#fff;padding:1px 6px;border-radius:3px;font-size:11px;">' + escapeHtml(_('当前使用中')) + '</span>'
					: '';
				return '<tr>' +
					'<td style="padding:6px 8px;border-bottom:1px solid #e5e5e5;"><strong>' + escapeHtml(it.name) + '</strong>' + badge + '<br><span style="font-size:11px;color:#777;">' + escapeHtml(it.path) + '</span></td>' +
					'<td style="padding:6px 8px;border-bottom:1px solid #e5e5e5;">' + escapeHtml(it.proto) + '</td>' +
					'<td style="padding:6px 8px;border-bottom:1px solid #e5e5e5;">' + escapeHtml(String(it.size)) + ' B</td>' +
					'<td style="padding:6px 8px;border-bottom:1px solid #e5e5e5;white-space:nowrap;">' +
						'<button type="button" class="btn cbi-button-action fs-use-payload" data-path="' + escapeHtml(it.path) + '" style="margin-right:6px;">' + escapeHtml(_('设为当前使用')) + '</button>' +
						'<button type="button" class="btn cbi-button-remove fs-del-payload" data-path="' + escapeHtml(it.path) + '">' + escapeHtml(_('删除')) + '</button>' +
					'</td>' +
				'</tr>';
			}).join('');

			return '<div id="fakesip-payload-list-wrap">' +
				'<table class="table" style="width:100%;border-collapse:collapse;font-size:13px;">' +
					'<thead>' +
						'<tr style="background:#f5f5f5;text-align:left;">' +
							'<th style="padding:6px 8px;border-bottom:1px solid #ccc;">' + escapeHtml(_('文件名 / 路径')) + '</th>' +
							'<th style="padding:6px 8px;border-bottom:1px solid #ccc;">' + escapeHtml(_('类型')) + '</th>' +
							'<th style="padding:6px 8px;border-bottom:1px solid #ccc;">' + escapeHtml(_('大小')) + '</th>' +
							'<th style="padding:6px 8px;border-bottom:1px solid #ccc;">' + escapeHtml(_('操作')) + '</th>' +
						'</tr>' +
					'</thead>' +
					'<tbody>' + rows + '</tbody>' +
				'</table>' +
			'</div>';
		}

		function bindPayloadTableEvents(container) {
			if (!container) return;
			var section_id = 'main';

			container.querySelectorAll('.fs-use-payload').forEach(function(btn) {
				btn.addEventListener('click', function() {
					var path = btn.getAttribute('data-path') || '';
					if (!path) return;

					uci.set('fakesip', section_id, 'payload_mode', 'custom');
					uci.set('fakesip', section_id, 'custom_file', path);

					if (payloadModeOpt) {
						var modeUi = payloadModeOpt.getUIElement(section_id);
						if (modeUi && typeof modeUi.setValue === 'function') modeUi.setValue('custom');
						var modeEl = document.getElementById(payloadModeOpt.cbid(section_id));
						if (modeEl) {
							modeEl.value = 'custom';
							modeEl.dispatchEvent(new Event('change', { bubbles: true }));
						}
					}

					if (customFileOpt) {
						var fileUi = customFileOpt.getUIElement(section_id);
						if (fileUi && typeof fileUi.setValue === 'function') fileUi.setValue(path);
						var fileEl = document.getElementById(customFileOpt.cbid(section_id));
						if (fileEl) {
							fileEl.value = path;
							fileEl.dispatchEvent(new Event('change', { bubbles: true }));
						}
					}

					ui.addNotification(null, E('p', _('已将负载方式切换为“自定义二进制文件 (-b)”并选中 %s，点击底部“保存并应用”即可生效。').format(path)), 'info');
					renderPayloadTable();
				});
			});

			container.querySelectorAll('.fs-del-payload').forEach(function(btn) {
				btn.addEventListener('click', function() {
					var path = btn.getAttribute('data-path') || '';
					if (!path) return;

					fs.exec(CTL_BIN, [ 'delete', path ]).then(function(res) {
						if (!res || res.code !== 0) {
							var errMsg = (res && res.stderr) ? res.stderr.trim() : _('删除失败');
							ui.addNotification(null, E('p', _('删除失败: %s').format(errMsg)), 'error');
							return;
						}
						ui.addNotification(null, E('p', _('已删除载荷文件: %s').format(path)), 'info');
						return renderPayloadTable();
					});
				});
			});
		}

		function renderPayloadTable() {
			return loadPayloadList().then(function(items) {
				var wrap = document.getElementById('fakesip-payload-list-wrap');
				if (!wrap) return;
				var temp = document.createElement('div');
				temp.innerHTML = buildPayloadTableHtml(items);
				if (temp.firstChild && wrap.parentNode) {
					wrap.parentNode.replaceChild(temp.firstChild, wrap);
					bindPayloadTableEvents(document.getElementById('fakesip-payload-list-wrap'));
				}
			});
		}

		payloadListOpt.cfgvalue = function() {
			return buildPayloadTableHtml(initialPayloads);
		};

		var sipPresetOpt = s.taboption('presets', form.DynamicList, 'sip_preset', _('预设 SIP 负载列表'),
			_('维护常用的 SIP URI 候选列表（支持添加或删除），保存后可在“基础设置 -> 当前使用的 SIP URI”下拉菜单中直接选用。'));
		sipPresetOpt.placeholder = 'sip:742918365@voip.qq.com';
		sipPresetOpt.validate = function(section_id, value) {
			if (!value || value.trim() === '') return true;
			if (!/^sip:[^\s@]+@[^\s]+$/i.test(value.trim())) {
				return _('SIP 负载必须符合 sip:标识@域名或IP 格式（例如 sip:742918365@voip.qq.com）');
			}
			return true;
		};

		/* TAB 3: 高级设置 */
		o = s.taboption('advanced', form.Flag, 'skip_fw_rules', _('跳过自动防火墙规则 (-f)'),
			_('【作用】禁用自动创建/清理 fw4 nftables 规则，仅在外部自行编写 nft 规则时开启。【默认值】关闭（0）。【允许范围】开启 / 关闭。'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'nfqnum', _('NFQUEUE 队列编号 (-n)'),
			_('【作用】指定 Netfilter 将待处理 UDP 包送入的队列号。【默认值】513（必填）。【允许范围】1 ~ 65535（避免与本机其他 NFQUEUE 程序冲突）。'));
		o.datatype = 'range(1,65535)';
		o.default = '513';
		o.rmempty = false;

		var fwmarkOpt = s.taboption('advanced', form.Value, 'fwmark', _('防火墙标记 fwmark (-m)'),
			_('【作用】给伪造发出的数据包打标记，供 nft 规则放行并绕过队列防止死循环（优先于 fwmask 确定）。【默认值】0x10000（必填）。【允许范围】1 ~ 4294967295（支持十进制或 0x 十六进制）。'));
		fwmarkOpt.default = '0x10000';
		fwmarkOpt.rmempty = false;
		fwmarkOpt.validate = function(section_id, value) {
			var v = parseUint32(value);
			if (isNaN(v) || v === 0) {
				return _('fwmark 必须为 1 ~ 4294967295 之间的有效整数（支持 0x 十六进制）');
			}
			return true;
		};

		var fwmaskOpt = s.taboption('advanced', form.Value, 'fwmask', _('标记掩码 fwmask (-x)'),
			_('【作用】指定比对 fwmark 时参与按位与运算的二进制位掩码。【默认值】0（必填，0 表示不单独设掩码，内部自动等同于 fwmark）。【允许范围】0，或满足 (fwmark & fwmask) == fwmark 的 1 ~ 4294967295 整数。'));
		fwmaskOpt.default = '0';
		fwmaskOpt.rmempty = false;
		fwmaskOpt.validate = function(section_id, value) {
			var maskVal = parseUint32(value);
			if (isNaN(maskVal)) {
				return _('fwmask 必须为 0 ~ 4294967295 之间的整数（支持 0x 十六进制）');
			}
			if (maskVal === 0) return true;

			var markRaw = fwmarkOpt.formvalue(section_id) || uci.get('fakesip', section_id, 'fwmark') || '0x10000';
			var markVal = parseUint32(markRaw);
			if (isNaN(markVal)) return true;

			if (((markVal & maskVal) >>> 0) !== markVal) {
				return _('掩码不合法：必须满足 (fwmark & fwmask) == fwmark。当前 fwmark=0x') +
					markVal.toString(16) + _('，建议填 0 或点击下方“一键对齐 fwmark”。');
			}
			return true;
		};

		var alignBtn = s.taboption('advanced', form.Button, '_align_fwmask', _('掩码一键对齐'));
		alignBtn.inputtitle = _('一键对齐当前 fwmark');
		alignBtn.inputstyle = 'action';
		alignBtn.onclick = function(ev, section_id) {
			var markRaw = fwmarkOpt.formvalue(section_id) || uci.get('fakesip', section_id, 'fwmark') || '0x10000';
			var markVal = parseUint32(markRaw);
			if (isNaN(markVal) || markVal === 0) {
				ui.addNotification(null, E('p', _('请先输入合法的非零 fwmark 值。')), 'warning');
				return;
			}
			var hexStr = '0x' + markVal.toString(16);
			var uiel = fwmaskOpt.getUIElement(section_id);
			if (uiel && typeof uiel.setValue === 'function') {
				uiel.setValue(hexStr);
			}
			var inputEl = document.getElementById(fwmaskOpt.cbid(section_id));
			if (inputEl) {
				inputEl.value = hexStr;
				inputEl.dispatchEvent(new Event('change', { bubbles: true }));
			}
			ui.addNotification(null, E('p', _('已将 fwmask 自动对齐为 ') + hexStr + _('，请点击“保存并应用”保存配置。')), 'info');
		};

		o = s.taboption('advanced', form.Value, 'repeat', _('重复发包次数 (-r)'),
			_('【作用】每次触发伪装时连续发送伪造报文的次数。【默认值】2（必填）。【允许范围】1 ~ 10（建议 1 ~ 4 以控制发包开销）。'));
		o.datatype = 'range(1,10)';
		o.default = '2';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'ttl', _('固定 TTL / Hop Limit (-t)'),
			_('【作用】伪造报文的生存时间，决定报文在路径第几跳被丢弃。【默认值】3（必填）。【允许范围】1 ~ 255（建议根据到运营商网关跳数微调）。'));
		o.datatype = 'range(1,255)';
		o.default = '3';
		o.rmempty = false;

		var disableHopOpt = s.taboption('advanced', form.Flag, 'disable_hop_est', _('禁用跳数估算 (-g)'),
			_('【作用】关闭根据对端 TTL 自动推算跳数的逻辑，严格使用固定 TTL 发包。【默认值】关闭（0）。【允许范围】开启 / 关闭（开启时动态 TTL 百分比必须为 0）。'));
		disableHopOpt.default = '0';
		disableHopOpt.rmempty = false;

		var dynPctOpt = s.taboption('advanced', form.Value, 'dynamic_pct', _('动态 TTL 提升百分比 (-y)'),
			_('【作用】在估算跳数基础上按百分比动态抬高发送 TTL。【默认值】0（必填，0 表示关闭动态提升）。【允许范围】0 ~ 99（当“禁用跳数估算”开启时必须为 0）。'));
		dynPctOpt.datatype = 'range(0,99)';
		dynPctOpt.default = '0';
		dynPctOpt.rmempty = false;
		dynPctOpt.validate = function(section_id, value) {
			var pct = parseInt(value, 10);
			if (isNaN(pct) || pct < 0 || pct > 99) {
				return _('动态 TTL 百分比必须在 0 ~ 99 之间');
			}
			var hopDisabled = disableHopOpt.formvalue(section_id);
			if (hopDisabled === '1' && pct > 0) {
				return _('已开启“禁用跳数估算 (-g)”，动态 TTL 百分比必须设为 0');
			}
			return true;
		};

		/* TAB 4: 日志查看（24小时） */
		o = s.taboption('logs', form.Button, '_clear_logs', _('日志操作'));
		o.inputtitle = _('清空日志');
		o.inputstyle = 'remove';
		o.onclick = function() {
			return fs.exec('/usr/share/fakesip/log_trim.sh', [ 'clear' ]).then(function() {
				var ta = document.getElementById('fakesip-log-viewer');
				if (ta) ta.value = '';
				ui.addNotification(null, E('p', _('FakeSIP 日志已清空。')), 'info');
			});
		};

		o = s.taboption('logs', form.DummyValue, '_log_view', _('最近 24 小时日志 (/tmp/fakesip.log)'));
		o.rawhtml = true;
		o.cfgvalue = function() {
			var content = logText && logText.trim() !== ''
				? logText
				: _('暂无日志（请确认已在“基础设置”中开启“启用文件日志”）。');
			return '<textarea id="fakesip-log-viewer" readonly="readonly" rows="18" ' +
				'style="width:100%;font-family:monospace;font-size:12px;background:#1e1e1e;color:#dcdcdc;padding:8px;border-radius:4px;">' +
				escapeHtml(content) +
				'</textarea>';
		};

		return m.render().then(function(node) {
			bindPayloadTableEvents(node.querySelector('#fakesip-payload-list-wrap'));

			var section_id = 'main';
			var protoDom = node.querySelector('#widget\\.' + genProtoOpt.cbid(section_id)) ||
				node.querySelector('#' + genProtoOpt.cbid(section_id));
			if (protoDom) {
				var sel = (protoDom.tagName === 'SELECT') ? protoDom : protoDom.querySelector('select');
				if (sel) {
					sel.addEventListener('change', function() {
						updateGeneratorRecommendation(section_id, sel.value);
					});
				}
			}

			var applyBtn = node.querySelector('.cbi-page-actions .cbi-button-apply, .cbi-page-actions .cbi-button-save');
			if (applyBtn) {
				applyBtn.addEventListener('click', function(ev) {
					var enabledVal = enabledOpt ? enabledOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'enabled');
					var isEnabled = (enabledVal === '1' || enabledVal === true);
					if (!isEnabled) {
						pollStatusUntilSettled(false, 6, '0').then(function() {
							refreshLogViewer();
						});
						return;
					}

					var ifaces = ifaceOpt ? ifaceOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'iface');
					if (!Array.isArray(ifaces)) {
						ifaces = (ifaces !== undefined && ifaces !== null && String(ifaces).trim() !== '') ? [ String(ifaces).trim() ] : [];
					}
					if (ifaces.length === 0) {
						ev.preventDefault();
						ev.stopPropagation();
						ui.addNotification(null, E('p', _('启用 FakeSIP 前必须至少勾选一个“目标网络接口”，当前未勾选任何接口，已阻止启用。')), 'error');
						return;
					}

					var modeVal = payloadModeOpt ? payloadModeOpt.formvalue(section_id) : (uci.get('fakesip', section_id, 'payload_mode') || 'sip');
					if (modeVal === 'custom') {
						var cfile = customFileOpt ? String(customFileOpt.formvalue(section_id) || '').trim() : String(uci.get('fakesip', section_id, 'custom_file') || '').trim();
						if (!cfile) {
							ev.preventDefault();
							ev.stopPropagation();
							ui.addNotification(null, E('p', _('选择“自定义二进制文件 (-b)”且启用插件时，必须填写或上传自定义二进制文件路径。')), 'error');
							return;
						}
					}

					var hopDisabledVal = disableHopOpt ? disableHopOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'disable_hop_est');
					var dynPctVal = dynPctOpt ? dynPctOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'dynamic_pct');
					var hopDisabled = (hopDisabledVal === '1' || hopDisabledVal === true);
					var dynPct = parseInt(dynPctVal, 10);
					if (hopDisabled && !isNaN(dynPct) && dynPct > 0) {
						ev.preventDefault();
						ev.stopPropagation();
						ui.addNotification(null, E('p', _('已开启“禁用跳数估算 (-g)”，动态 TTL 提升百分比必须设为 0，已阻止启用。')), 'error');
						return;
					}

					pollStatusUntilSettled(true, 6, '1').then(function() {
						refreshLogViewer();
					});
				}, true);
			}
			return node;
		});
	}
});
