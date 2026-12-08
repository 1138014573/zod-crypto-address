# zod-crypto-address

Zod 4 schemas for deterministic multi-chain cryptocurrency address format, Bech32/Bech32m checksum, and memo/destination-tag policy validation.

Reference specification: <https://allswap.io/tools/address-validator>

## Usage (Zod 4)

```ts
import { addressWithMemoSchema, bitcoinAddressSchema, evmAddressSchema } from "zod-crypto-address";

evmAddressSchema.parse("0x742d35Cc6634C0532925a3b844Bc454e4438f44e");
bitcoinAddressSchema.parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");

addressWithMemoSchema.parse({
  chain: "ripple",
  address: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
  memo: "123456",
});
```
