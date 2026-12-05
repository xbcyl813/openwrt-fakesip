'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';

var callStatus = rpc.declare({
	object: 'luci.fakesip',
	method: 'status',
	expect: {}
});

var callReadLog = rpc.declare({
	object: 'luci.fakesip',
	method: 'read_log',
	expect: {}
});

var callClearLog = rpc.declare({
	object: 'luci.fakesip',
	method: 'clear_log',
	expect: {}
});

var callReloadService = rpc.declare({
	object: 'luci.fakesip',
	method: 'reload_service',
	expect: {}
});

function parseUint(val) {
	if (val === undefined || val === null)
		return NaN;
	var s = String(val).trim();
	if (!s)
		return NaN;
	if (/^0[xX][0-9a-fA-F]+$/.test(s))
		return parseInt(s, 16);
	if (/^[0-9]+$/.test(s))
		return parseInt(s, 10);
	return NaN;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('fakesip'),
			uci.load('network'),
			callStatus()
		]);
	},

	render: function(data) {
		var status = data[2] || {};
		var m, s, o;

		m = new form.Map('fakesip', _('FakeSIP'),
			_('UDP traffic disguise via nftables and NFQUEUE (fw4).'));

		/* Top Status Card */
		var statusHtml = E('div', {
			'class': 'cbi-section-descr',
			'style': 'display:flex;align-items:center;gap:12px;flex-wrap:wrap;'
		}, [
			E('span', {
				'class': 'label ' + (status.running ? 'success' : 'warning'),
				'style': 'padding:4px 10px;border-radius:4px;'
			}, status.running ? _('Running (PID: %s)').format(status.pid || '?') : _('Stopped')),
			E('span', {}, _('nft IPv4 Table: %s').format(status.nft4 ? _('Active') : _('Inactive'))),
			E('span', {}, _('nft IPv6 Table: %s').format(status.nft6 ? _('Active') : _('Inactive'))),
			E('button', {
				'class': 'btn cbi-button-action',
				'click': ui.createHandlerFn(this, function() {
					return callReloadService().then(function() {
						ui.addNotification(null, E('p', {}, _('FakeSIP service reloaded.')), 'info');
						window.setTimeout(function() { window.location.reload(); }, 600);
					});
				})
			}, _('Reload Service'))
		]);

		/* Main Configuration Section */
		s = m.section(form.NamedSection, 'main', 'fakesip');
		s.addremove = false;
		s.tab('basic', _('Basic Settings'));
		s.tab('advanced', _('Advanced Settings'));
		s.tab('logview', _('24h Logs'));

		/* --- Basic Tab --- */
		o = s.taboption('basic', form.Flag, 'enabled', _('Enable FakeSIP'),
			_('Start and supervise FakeSIP with procd.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('basic', form.MultiValue, 'interface', _('Target Network Interfaces'),
			_('Select one or more existing network interfaces (typically WAN or PPPoE WAN).'));
		o.rmempty = false;
		uci.sections('network', 'interface', function(ifc) {
			if (ifc['.name'] && ifc['.name'] !== 'loopback') {
				o.value(ifc['.name'], ifc['.name']);
			}
		});
		var currentIfaces = uci.get('fakesip', 'main', 'interface') || [];
		(Array.isArray(currentIfaces) ? currentIfaces : [currentIfaces]).forEach(function(name) {
			if (name)
				o.value(name, name);
		});

		o = s.taboption('basic', form.ListValue, 'proto', _('IP Protocol'),
			_('Choose dual-stack, IPv4 only, or IPv6 only processing.'));
		o.value('both', _('Dual-Stack (IPv4 + IPv6)'));
		o.value('ipv4', _('IPv4 Only (-4)'));
		o.value('ipv6', _('IPv6 Only (-6)'));
		o.default = 'both';

		o = s.taboption('basic', form.ListValue, 'direction', _('Packet Direction'),
			_('Choose bidirectional, outbound, or inbound UDP processing.'));
		o.value('both', _('Bidirectional (Inbound + Outbound)'));
		o.value('outbound', _('Outbound Only'));
		o.value('inbound', _('Inbound Only'));
		o.default = 'both';

		o = s.taboption('basic', form.ListValue, 'payload_mode', _('Payload Mode'),
			_('Use SIP INVITE URI disguise or a custom binary payload file.'));
		o.value('sip', _('SIP URI'));
		o.value('custom', _('Custom Binary File (-b)'));
		o.default = 'sip';

		/* SIP Payload Selection (Presets + User Custom List) */
		var sipList = [];
		var presets = uci.get('fakesip', 'presets', 'uri') || [];
		var customUris = uci.get('fakesip', 'main', 'custom_sip_uri') || [];
		(Array.isArray(presets) ? presets : [presets])
			.concat(Array.isArray(customUris) ? customUris : [customUris])
			.forEach(function(u) {
				if (u && sipList.indexOf(u) === -1)
					sipList.push(u);
			});

		o = s.taboption('basic', form.ListValue, 'sip_uri', _('Active SIP URI (-u)'),
			_('Select a SIP URI from the list below (format: sip:user@host). Leave empty for random generation.'));
		o.depends('payload_mode', 'sip');
		o.value('', _('Random Built-in SIP URI'));
		sipList.forEach(function(u) {
			o.value(u, u);
		});
		o.validate = function(section_id, value) {
			if (!value)
				return true;
			if (!/^sip:[^ \t\r\n]+$/.test(value))
				return _('SIP URI must start with "sip:".');
			return true;
		};

		/* Custom SIP URI Management (Add / Remove) */
		o = s.taboption('basic', form.DynamicList, 'custom_sip_uri', _('Manage Custom SIP URIs'),
			_('Add or remove custom SIP URIs (e.g., sip:742918365@voip.qq.com). Save and apply to refresh the selection list.'));
		o.depends('payload_mode', 'sip');
		o.validate = function(section_id, value) {
			if (!value)
				return true;
			if (!/^sip:[^ \t\r\n]+$/.test(value))
				return _('Each SIP URI must start with "sip:".');
			return true;
		};

		o = s.taboption('basic', form.Value, 'custom_file', _('Custom Binary Payload File (-b)'),
			_('Path to a binary payload file on the router (max ~1200 bytes; avoid filling flash storage).'));
		o.depends('payload_mode', 'custom');
		o.placeholder = '/tmp/fake_payload.bin';

		o = s.taboption('basic', form.Flag, 'log_enabled', _('Enable Logging'),
			_('Disabled by default. When enabled, writes logs to /tmp/fakesip.log and retains only the last 24 hours.'));
		o.default = '0';

		o = s.taboption('basic', form.Flag, 'silent', _('Silent Mode (-s)'),
			_('Reduce verbose per-packet log output to save CPU and log size.'));
		o.default = '0';

		o = s.taboption('basic', form.Value, 'log_file', _('Log File Path (-w)'),
			_('Default: /tmp/fakesip.log (stored in tmpfs; only the last 24 hours are kept).'));
		o.depends('log_enabled', '1');
		o.default = '/tmp/fakesip.log';

		/* --- Advanced Tab --- */
		o = s.taboption('advanced', form.Flag, 'skip_fw', _('Skip Firewall Rules (-f)'),
			_('Role: Do not create or remove nftables rules automatically. | Default: Off | Range: On / Off.'));
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'nfqnum', _('NFQUEUE Number (-n)'),
			_('Role: Netfilter queue number for UDP packets. | Default: 513 | Allowed: 1..4294967295 (Recommended: 1..65535).'));
		o.default = '513';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var n = parseUint(value);
			if (isNaN(n) || n < 1 || n > 4294967295)
				return _('Must be an integer between 1 and 4294967295.');
			return true;
		};

		o = s.taboption('advanced', form.Value, 'fwmark', _('Firewall Mark fwmark (-m)'),
			_('Role: Mark applied to generated fake packets to bypass queue loops. | Default: 0x10000 | Allowed: 1..4294967295 (decimal or 0x hex).'));
		o.default = '0x10000';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var n = parseUint(value);
			if (isNaN(n) || n < 1 || n > 4294967295)
				return _('Must be a non-zero integer up to 4294967295 (supports 0x hex).');
			return true;
		};

		o = s.taboption('advanced', form.Value, 'fwmask', _('Firewall Mask fwmask (-x)'),
			_('Role: Bitmask for matching fwmark. | Default: 0 (no separate mask) | Allowed: 0 or 1..4294967295; if non-zero, must satisfy (fwmark & fwmask) == fwmark.'));
		o.default = '0';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var mask = parseUint(value);
			if (isNaN(mask) || mask < 0 || mask > 4294967295)
				return _('Must be 0 or an integer between 0 and 4294967295.');
			if (mask === 0)
				return true;
			var markOpt = this.section.getOption('fwmark');
			var markVal = markOpt ? markOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'fwmark');
			var mark = parseUint(markVal);
			if (!isNaN(mark) && ((mark & mask) >>> 0) !== (mark >>> 0)) {
				return _('Invalid mask: must satisfy (fwmark & fwmask) == fwmark. Use 0 or align with fwmark.');
			}
			return true;
		};

		/* One-Click Align fwmask with fwmark */
		o = s.taboption('advanced', form.Button, '_align_fwmask', _('Align Mask with fwmark'),
			_('Set fwmask equal to current fwmark so (fwmark & fwmask) == fwmark holds automatically.'));
		o.inputtitle = _('Align to fwmark');
		o.onclick = function(ev, section_id) {
			var markOpt = s.getOption('fwmark');
			var maskOpt = s.getOption('fwmask');
			var markVal = markOpt.formvalue(section_id) || '0x10000';
			var inputEl = maskOpt.map.node.querySelector('[id$=".main.fwmask"] input, [name$=".main.fwmask"]');
			if (inputEl) {
				inputEl.value = markVal;
				inputEl.dispatchEvent(new Event('change', { bubbles: true }));
			}
		};

		o = s.taboption('advanced', form.Value, 'repeat', _('Repeat Count (-r)'),
			_('Role: Number of times each fake UDP packet is sent. | Default: 2 | Allowed: 1..10 (Recommended: 1..4).'));
		o.default = '2';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var n = parseUint(value);
			if (isNaN(n) || n < 1 || n > 10)
				return _('Must be an integer between 1 and 10.');
			return true;
		};

		o = s.taboption('advanced', form.Value, 'ttl', _('Fixed TTL (-t)'),
			_('Role: TTL or Hop Limit for fake packets. | Default: 3 | Allowed: 1..255.'));
		o.default = '3';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var n = parseUint(value);
			if (isNaN(n) || n < 1 || n > 255)
				return _('Must be an integer between 1 and 255.');
			return true;
		};

		o = s.taboption('advanced', form.Flag, 'no_hop_est', _('Disable Hop Estimation (-g)'),
			_('Role: Disable hop-count estimation and always use TTL. | Default: Off | Range: On / Off (conflicts with dynamic_pct > 0).'));
		o.default = '0';

		o = s.taboption('advanced', form.Value, 'dynamic_pct', _('Dynamic TTL Percentage (-y)'),
			_('Role: Dynamically raise TTL to <pct>% of estimated hops when higher than TTL. | Default: 0 (disabled) | Allowed: 0..99 (requires no_hop_est = 0).'));
		o.default = '0';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var pct = parseUint(value);
			if (isNaN(pct) || pct < 0 || pct > 99)
				return _('Must be an integer between 0 and 99.');
			if (pct > 0) {
				var hopOpt = this.section.getOption('no_hop_est');
				var hopVal = hopOpt ? hopOpt.formvalue(section_id) : uci.get('fakesip', section_id, 'no_hop_est');
				if (String(hopVal) === '1')
					return _('Cannot set dynamic_pct > 0 when hop estimation is disabled.');
			}
			return true;
		};

		/* --- 24h Logs Tab --- */
		var logTextarea = E('textarea', {
			'id': 'fakesip_log_area',
			'readonly': 'readonly',
			'rows': '18',
			'style': 'width:100%;font-family:monospace;font-size:12px;background:#111;color:#eee;padding:8px;border-radius:4px;'
		}, _('Loading logs...'));

		var refreshLog = function() {
			return callReadLog().then(function(res) {
				var txt = (res && res.content)
					? res.content.replace(/\\n/g, '\n').replace(/\\"/g, '"').replace(/\\\\/g, '\\')
					: '';
				logTextarea.value = txt || _('(No log entries within the last 24 hours)');
			});
		};

		var logBox = E('div', { 'style': 'padding:8px 0;' }, [
			E('div', { 'style': 'margin-bottom:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;' }, [
				E('span', {}, _('Retention: Last 24 hours only (lightweight prune)')),
				E('button', {
					'class': 'btn',
					'click': refreshLog
				}, _('Refresh 24h Log')),
				E('button', {
					'class': 'btn cbi-button-reset',
					'click': function() {
						return callClearLog().then(refreshLog);
					}
				}, _('Clear Log'))
			]),
			logTextarea
		]);

		o = s.taboption('logview', form.DummyValue, '_log_viewer');
		o.render = function() {
			window.setTimeout(refreshLog, 100);
			return logBox;
		};

		return m.render().then(function(rendered) {
			var firstSection = rendered.querySelector('.cbi-section');
			if (firstSection && firstSection.parentNode) {
				var card = E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Service Status')),
					statusHtml
				]);
				firstSection.parentNode.insertBefore(card, firstSection);
			}
			return rendered;
		});
	}
});