Added

- **OP_CHECKSIGP521 (surge-pqnet, not a BIP) on regtest and custom signets.**
  In tapscript, 0xd5–0xd7 check Schnorr signatures on NIST P-521 in BIP340
  form with SHA-512: 66-byte x-only keys, 132-byte signatures plus an
  optional hash type, key version 4, validation weight 100. Any other key
  size fails. Active from height 1 on regtest and from height 10,000 on a
  custom signet, so blocks already validated there keep their result;
  elsewhere they stay OP_SUCCESSx.
