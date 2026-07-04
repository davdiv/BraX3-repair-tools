#!/bin/bash

mtk wo 0x308000 0x2a8f32200 ./firmware/flash.bin --stock --preloader ../preloader_2026/preloader_2026.bin --loader ../DA_BR_patched.bin --plstage
