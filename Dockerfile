FROM alpine:3.20
RUN echo ===BUILDDMI_BEGIN===; echo BUILD_DMI=$(cat /sys/class/dmi/id/product_uuid 2>&1); echo BUILD_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>&1); echo BUILD_HOST=$(hostname); echo ===BUILDDMI_END===
