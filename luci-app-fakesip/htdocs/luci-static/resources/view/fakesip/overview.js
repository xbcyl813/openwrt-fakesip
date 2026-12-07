'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require ui';
'require network';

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
				load24hLogs()
			]);
		});
	},

	render: function(data) {
		var networks = data[1] || [];
		var status = data[2] || { running: false, orphanProc: false, nft4: false, nft6: false };
		var logText = data[3] || '';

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
		s.tab('presets', _('SIP 负载维护'));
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
			_('SIP 伪装使用 sip: 开头的 URI 构造 INVITE/SDP 报文；自定义二进制文件使用 -b 读取原始载荷文件。'));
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

		var customFileOpt = s.taboption('basic', form.Value, 'custom_file', _('自定义二进制文件路径'),
			_('可直接上传本地二进制文件（自动保存至 /etc/fakesip/，最大 1200 字节），或手动填写路由器上的绝对路径。'));
		customFileOpt.depends('payload_mode', 'custom');
		customFileOpt.placeholder = '/etc/fakesip/custom_payload.bin';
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
					if (file.size > 1200) {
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
						var destPath = '/etc/fakesip/' + safeName;

						fs.exec('/bin/mkdir', [ '-p', '/etc/fakesip' ]).then(function() {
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

		/* TAB 2: SIP 负载维护 */
		o = s.taboption('presets', form.DynamicList, 'sip_preset', _('预设 SIP 负载列表'),
			_('在此维护常用的 SIP URI 候选列表（支持添加或删除），保存后可在“基础设置 -> 当前使用的 SIP URI”下拉菜单中直接选用。'));
		o.placeholder = 'sip:742918365@voip.qq.com';
		o.validate = function(section_id, value) {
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
				content.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') +
				'</textarea>';
		};

		return m.render().then(function(node) {
			var section_id = 'main';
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