ARCHS = arm64
TARGET = iphone:clang:16.5:15.0

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = TetherMeReborn
TetherMeReborn_FILES = Tweak.mm
TetherMeReborn_USE_MODULES = 0
TetherMeReborn_CFLAGS = -fobjc-arc -Wno-unused-function
TetherMeReborn_LDFLAGS = -Wl,-undefined,dynamic_lookup -L/opt/theos-rh/lib
TetherMeReborn_FRAMEWORKS = Foundation CoreFoundation UIKit

SUBPROJECTS += tool

include $(THEOS_MAKE_PATH)/tweak.mk
include $(THEOS_MAKE_PATH)/aggregate.mk
