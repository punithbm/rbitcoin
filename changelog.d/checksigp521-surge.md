Added

- **OP_CHECKSIGP521 (surge-pqnet, not a BIP) on regtest and custom signets.**
  In tapscript, 0xd5–0xd7 check Schnorr signatures on NIST P-521 in BIP340
  form with SHA-512: 66-byte x-only keys, 132-byte signatures plus an
  optional hash type, key version 4, validation weight 100. Any other key
  size fails. On and off with OP_CHECKSHRINCS; elsewhere they stay
  OP_SUCCESSx.
