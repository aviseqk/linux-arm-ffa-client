ifneq ($(KERNELRELEASE),)

obj-m += arm-ffa-client.o

arm-ffa-client-y := ffa-client-main.o \
		helpers/ffa-direct-msg.o \
		helpers/ffa-indirect-msg.o \
		helpers/ffa-notifications.o \
		helpers/ffa-memory.o

ccflags-y := -I$(src)/include

else

ROOT          ?= $(abspath $(CURDIR))

KDIR ?= $(ROOT)/../kvm-ffa-guest-relay/linux/
KOBJ_DIR ?= $(ROOT)/../kvm-ffa-guest-relay/out/linux/host
KOUT ?= $(ROOT)/build

ARCH ?= arm64
CROSS_COMPILE ?= aarch64-none-linux-gnu-

.PHONY: all clean rebuild

all:
	mkdir -p $(KOUT)

	$(MAKE) -C $(KDIR) \
		O=$(KOBJ_DIR) \
		M=$(ROOT) \
		MO=$(KOUT) \
		ARCH=$(ARCH) \
		CROSS_COMPILE="$(CROSS_COMPILE)" \
		modules

clean:
	$(MAKE) -C $(KDIR) \
		O=$(KOBJ_DIR) \
		M=$(ROOT) \
		MO=$(KOUT) \
		ARCH=$(ARCH) \
		CROSS_COMPILE="$(CROSS_COMPILE)" \
		clean

rebuild: clean
	$(MAKE) all

endif
