#![no_std]
#![no_main]
mldsa_fw::fw_main!("op=mldsa65_verify\n\0", mldsa_fw::op_65);
