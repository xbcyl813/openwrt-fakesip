[中文说明](./README.md) | [English]

FakeSIP — OpenWrt UDP Traffic Disguise Plugin

UDP traffic disguise daemon for OpenWrt powered by nftables (fw4) and NFQUEUE, paired with a LuCI JavaScript management interface.

🧩 Architecture: Backend Daemon + Frontend UI

fakesip (Backend Package) Builds and runs the C daemon with procd supervision, parameter validation, lightweight 24-hour log pruning, and interface ifup plus firewall reload hooks.

luci-app-fakesip (LuCI Frontend Package) Provides the LuCI JavaScript view, menu and ACL definitions, rpcd status/log methods, and Simplified Chinese (zh_Hans) localization.

🚀 Key Features

•	Protocol & Direction Control: Supports dual-stack (IPv4 + IPv6), IPv4-only, and IPv6-only operation, with selectable bidirectional, outbound-only, or inbound-only UDP processing.

•	Payload Modes: Supports built-in and user-managed SIP URI lists (with add/remove support) as well as custom binary payload files.

•	Advanced Parameters & Mask Validation: Exposes queue number, repeat count, fixed TTL, hop estimation toggle, and dynamic TTL percentage; fwmask includes bitmask validation and a one-click align-to-fwmark action to prevent configuration errors.

•	24-Hour Lightweight Logging (Off by Default): Logging is disabled by default; when enabled, writes to /tmp/fakesip.log while retaining only the last 24 hours, with UI refresh and clear controls.

•	Upstream Source Fixes: Incorporates fixes for IPv6 UDP length and byte order, ip6tables rule handling, duplicate nft invocation cleanup, custom payload length handling, and safe E_INFO macro wrapping.

📁 Directory & File Layout

•	fakesip/: Contains Makefile, src/ (source files and build Makefile), and files/ (default UCI configuration, procd init script, interface hotplug, and firewall hook scripts).

•	luci-app-fakesip/: Contains Makefile, po/zh_Hans/ translation files, and root/ organized by target layout with the LuCI JS view, menu.d, acl.d, and rpcd scripts.

🛠️ Build & Usage Notes

•	GitHub Actions Builds: Supports building packages via workflow with the OpenWrt SDK for both manual dispatch and tag-based releases.

•	Verification Flow: After enabling the service, check process status and nft table state at the top of the view before adjusting interface selections and advanced options.


