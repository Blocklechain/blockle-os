#![no_std]
#![no_main]
mldsa_fw::fw_main!("op=mldsa87_verify\n\0", mldsa_fw::op_87);
