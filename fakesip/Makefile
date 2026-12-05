include $(TOPDIR)/rules.mk

PKG_NAME:=fakesip
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-or-later

include $(INCLUDE_DIR)/package.mk

define Package/fakesip
  SECTION:=net
  CATEGORY:=Network
  TITLE:=FakeSIP UDP traffic disguise daemon
  DEPENDS:=+libnetfilter-queue +nftables +kmod-nft-queue +kmod-nf-conntrack +kmod-nft-nat
endef

define Package/fakesip/description
  Disguises initial UDP packets as SIP traffic using nftables and NFQUEUE.
endef

define Package/fakesip/conffiles
/etc/config/fakesip
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -Wall -Wextra" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		LIBS="-lnetfilter_queue"
endef

define Package/fakesip/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/fakesip $(1)/usr/bin/fakesip

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/fakesip.config $(1)/etc/config/fakesip

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/fakesip.init $(1)/etc/init.d/fakesip

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/fakesip.hotplug $(1)/etc/hotplug.d/iface/99-fakesip

	$(INSTALL_DIR) $(1)/etc/hotplug.d/firewall
	$(INSTALL_BIN) ./files/fakesip.fw $(1)/etc/hotplug.d/firewall/99-fakesip
endef

$(eval $(call BuildPackage,fakesip))