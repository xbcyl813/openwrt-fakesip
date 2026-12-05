include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for FakeSIP
LUCI_DEPENDS:=+fakesip +luci-base +rpcd-mod-file
LUCI_PKGARCH:=all

PKG_LICENSE:=GPL-3.0-or-later

include $(LUCI_BUILD_DIR)/../luci.mk

# call BuildPackage - OpenWrt buildroot signature