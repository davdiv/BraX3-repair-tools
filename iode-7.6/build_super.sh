#!/bin/bash

set -e
cd firmware
lpmake \
  --metadata-size 65536 \
  --super-name super \
  --block-size 4096 \
  --metadata-slots 3 \
  --virtual-ab \
  --device super:9663676416 \
  --partition system_a:readonly:601194496:default     --image system_a=system.img \
  --partition system_ext_a:readonly:277884928:default --image system_ext_a=system_ext.img \
  --partition vendor_a:readonly:150446080:default     --image vendor_a=vendor.img \
  --partition product_a:readonly:804491264:default    --image product_a=product.img \
  --partition odm_dlkm_a:readonly:348160:default      --image odm_dlkm_a=odm_dlkm.img \
  --partition system_dlkm_a:readonly:348160:default   --image system_dlkm_a=system_dlkm.img \
  --partition vendor_dlkm_a:readonly:13131776:default --image vendor_dlkm_a=vendor_dlkm.img \
  --force-full-image \
  --output super.img
