include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for FakeSIP
LUCI_DEPENDS:=+fakesip +luci-base
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

define Package/luci-app-fakesip/conffiles
/etc/config/fakesip
endef

# call BuildPackage - OpenWrt buildroot will automatically inject the
# necessary dependencies and apply the appropriate LuCI build rules.