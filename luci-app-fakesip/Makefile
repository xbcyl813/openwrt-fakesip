include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for FakeSIP
LUCI_DEPENDS:=+fakesip +luci-base +rpcd-mod-file
LUCI_PKGARCH:=all

PKG_LICENSE:=GPL-3.0-or-later

ifneq ($(wildcard $(TOPDIR)/feeds/luci/luci.mk),)
  include $(TOPDIR)/feeds/luci/luci.mk
else ifneq ($(wildcard $(TOPDIR)/package/feeds/luci/luci.mk),)
  include $(TOPDIR)/package/feeds/luci/luci.mk
else ifneq ($(LUCI_BUILD_DIR),)
  include $(LUCI_BUILD_DIR)/../luci.mk
else
  $(error Cannot find luci.mk; please run './scripts/feeds update luci && ./scripts/feeds install -a -p luci')
endif

# call BuildPackage - OpenWrt buildroot signature
