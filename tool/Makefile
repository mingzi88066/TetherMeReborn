ARCHS = arm64
TARGET = iphone:clang:16.5:15.0

include $(THEOS)/makefiles/common.mk

TOOL_NAME = toggletether
toggletether_FILES = toggletether.m
toggletether_LDFLAGS = -Wl,-undefined,dynamic_lookup -L/opt/theos-rh/lib
toggletether_FRAMEWORKS = Foundation CoreFoundation SystemConfiguration
toggletether_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk
