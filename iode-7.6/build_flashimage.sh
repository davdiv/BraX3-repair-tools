#!/bin/bash
set -euo pipefail
OUTPUT="./firmware/flash.bin"
FIRMWARE_DIR=./firmware
BS=512
BASE=0x308000
END=0x2a923a200
SIZE=$((END - BASE))
truncate -s "$SIZE" "$OUTPUT"
write_part() {
    local name="$1" offset="$2"
    local fwm="${FIRMWARE_DIR}/${name}.img"
    local src=""
    if [[ -s "$fwm" ]]; then src="$fwm"
    else return 0
    fi
    local skip=$(( (offset - BASE) / BS ))
    [[ $skip -lt 0 ]] && return 0
    local bytes=$(stat -L -c %s "$src")
    local count=$(( (bytes + BS - 1) / BS ))
    echo -e "${name}\t0x$(printf %x $offset)\t$src"
    dd if="$src" of="$OUTPUT" bs=$BS seek=$skip count=$count conv=notrunc,sparse status=none
}
# write_part proinfo            0x8000
write_part misc               0x308000
write_part para               0x388000
write_part expdb              0x408000
write_part frp                0x8408000
write_part nvcfg              0x8508000
write_part nvdata             0xa508000
write_part vbmeta             0x0e508000
write_part vbmeta_system      0x0ed08000
write_part vbmeta_vendor      0x0f508000
write_part vbmeta_b           0x0fd08000
write_part vbmeta_system_b    0x10508000
write_part vbmeta_vendor_b    0x10d08000
write_part metadata           0x11508000
write_part persist            0x15508000
write_part protect1           0x18800000
write_part protect2           0x19000000
write_part seccfg             0x19800000
write_part otp                0x1a000000
write_part pstore             0x1cb00000
write_part md1img             0x25000000
write_part spmfw              0x31800000
write_part mcf_ota            0x31900000
write_part pi_img             0x33900000
write_part dpm                0x33a00000
write_part scp                0x33e00000
write_part vcp                0x34400000
write_part sspm               0x34a00000
write_part mcupm              0x34b00000
write_part gz                 0x34c00000
write_part lk                 0x36c00000
write_part boot               0x37c00000
write_part vendor_boot        0x3bc00000
write_part init_boot          0x3fc00000
write_part dtbo               0x40400000
write_part tee                0x40c00000
write_part connsys_bt         0x41100000
write_part connsys_wifi       0x41900000
write_part connsys_gnss       0x42100000
write_part sec1               0x42900000
write_part nvram              0x42b00000
write_part boot_para          0x46b00000
write_part dram_para          0x46c00000
write_part logo               0x48500000
write_part md1img_b           0x49800000
write_part spmfw_b            0x56000000
write_part mcf_ota_b          0x56100000
write_part pi_img_b           0x58100000
write_part dpm_b              0x58200000
write_part scp_b              0x58600000
write_part vcp_b              0x58c00000
write_part sspm_b             0x59200000
write_part mcupm_b            0x59300000
write_part gz_b               0x59400000
write_part lk_b               0x5b400000
write_part boot_b             0x5c400000
write_part vendor_boot_b      0x60400000
write_part connsys_bt_b       0x64400000
write_part connsys_wifi_b     0x64c00000
write_part connsys_gnss_b     0x65400000
write_part dtbo_b             0x65c00000
write_part logo_b             0x66400000
write_part tee_b              0x67400000
write_part init_boot_b        0x67900000
write_part super              0x68800000
write_part userdata           0x2a8800000
