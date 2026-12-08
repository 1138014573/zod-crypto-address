import { z } from "zod";

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

export function verifyBech32Checksum(address: string): { valid: boolean; hrp: string | null } {
  if (address.length < 8 || address.length > 108) return { valid: false, hrp: null };
  if (/[a-z]/.test(address) && /[A-Z]/.test(address)) return { valid: false, hrp: null };
  const lower = address.toLowerCase();
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) return { valid: false, hrp: null };
  const hrp = lower.slice(0, pos);
  const dataPart = lower.slice(pos + 1);
  const values: number[] = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx < 0) return { valid: false, hrp };
    values.push(idx);
  }
  const expanded: number[] = [];
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) >> 5);
  expanded.push(0);
  for (let i = 0; i < hrp.length; i++) expanded.push(hrp.charCodeAt(i) & 31);
  expanded.push(...values);
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of expanded) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk ^= gen[i];
    }
  }
  return { valid: chk === 1 || chk === 0x2bc830a3, hrp };
}

export const evmAddressSchema = z
  .string()
  .trim()
  .regex(/^0x[0-9a-fA-F]{40}$/, "Invalid EVM hex address");

export const bitcoinAddressSchema = z
  .string()
  .trim()
  .refine(
    (val) => {
      if (/^(bc1|tb1)/i.test(val)) {
        const res = verifyBech32Checksum(val);
        return res.valid && (res.hrp === "bc" || res.hrp === "tb");
      }
      return /^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(val);
    },
    { message: "Invalid Bitcoin Legacy, P2SH, or Bech32/Bech32m address" }
  );

export const solanaAddressSchema = z
  .string()
  .trim()
  .regex(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/, "Invalid Solana Base58 address");

export const tronAddressSchema = z
  .string()
  .trim()
  .regex(/^T[1-9A-HJ-NP-Za-km-z]{33}$/, "Invalid TRON Base58Check address");

export const xrpAddressSchema = z
  .string()
  .trim()
  .regex(/^(r[1-9A-HJ-NP-Za-km-z]{24,34}|[XT][1-9A-HJ-NP-Za-km-z]{46})$/, "Invalid XRP address");

export const tonAddressSchema = z
  .string()
  .trim()
  .regex(/^((EQ|UQ|kQ|0Q)[A-Za-z0-9_-]{46}|-?[0-9]+:[0-9a-fA-F]{64})$/, "Invalid TON address");

export const hex64AddressSchema = z
  .string()
  .trim()
  .regex(/^0x[0-9a-fA-F]{64}$/, "Invalid 64-byte hex address");

export const SUPPORTED_CHAINS = [
  "ethereum", "arbitrum", "optimism", "base", "polygon", "bsc", "avalanche", "fantom",
  "linea", "scroll", "zksync", "blast", "mantle", "celo", "gnosis", "cronos",
  "bitcoin", "solana", "tron", "ripple", "ton", "sui", "aptos", "starknet",
  "cosmos", "osmosis", "celestia", "injective", "sei", "thorchain", "dydx",
  "cardano", "stellar", "near", "polkadot", "kusama", "algorand", "hedera", "filecoin",
] as const;

export type SupportedChain = (typeof SUPPORTED_CHAINS)[number];

const EVM_SET = new Set<string>([
  "ethereum", "arbitrum", "optimism", "base", "polygon", "bsc", "avalanche", "fantom",
  "linea", "scroll", "zksync", "blast", "mantle", "celo", "gnosis", "cronos",
]);

const COSMOS_HRP: Record<string, string> = {
  cosmos: "cosmos",
  osmosis: "osmo",
  celestia: "celestia",
  injective: "inj",
  sei: "sei",
  thorchain: "thor",
  dydx: "dydx",
};

const MEMO_OPTIONAL = new Set<string>([
  "solana", "ton", "stellar", "cosmos", "osmosis", "celestia", "injective",
  "sei", "thorchain", "dydx", "near", "algorand", "hedera",
]);

export function isValidChainAddress(chain: SupportedChain, address: string): boolean {
  const addr = address.trim();
  if (EVM_SET.has(chain)) return evmAddressSchema.safeParse(addr).success;
  if (chain === "bitcoin") return bitcoinAddressSchema.safeParse(addr).success;
  if (chain === "solana") return solanaAddressSchema.safeParse(addr).success;
  if (chain === "tron") return tronAddressSchema.safeParse(addr).success;
  if (chain === "ripple") return xrpAddressSchema.safeParse(addr).success;
  if (chain === "ton") return tonAddressSchema.safeParse(addr).success;
  if (chain === "sui" || chain === "aptos" || chain === "starknet") {
    return hex64AddressSchema.safeParse(addr).success;
  }
  if (chain in COSMOS_HRP) {
    const res = verifyBech32Checksum(addr);
    return res.valid && res.hrp === COSMOS_HRP[chain];
  }
  if (chain === "cardano") {
    const res = verifyBech32Checksum(addr);
    return res.valid && (res.hrp === "addr" || res.hrp === "addr_test");
  }
  if (chain === "stellar") return /^[GM][A-Z2-7]{55}$/.test(addr);
  if (chain === "near") return /^[0-9a-f]{64}$/.test(addr) || /^([a-z0-9_-]+\.)*[a-z0-9_-]+\.(near|tg)$/.test(addr);
  if (chain === "polkadot" || chain === "kusama") return /^[1-9A-HJ-NP-Za-km-z]{46,48}$/.test(addr);
  if (chain === "algorand") return /^[A-Z2-7]{58}$/.test(addr);
  if (chain === "hedera") return /^0\.0\.[1-9][0-9]*$/.test(addr);
  if (chain === "filecoin") return /^f[0-4][a-z0-9]{1,84}$/.test(addr);
  return false;
}

export const addressWithMemoSchema = z
  .object({
    chain: z.enum(SUPPORTED_CHAINS),
    address: z.string().trim().min(1),
    memo: z.string().trim().optional(),
  })
  .superRefine((val, ctx) => {
    if (!isValidChainAddress(val.chain, val.address)) {
      ctx.addIssue({
        code: "custom",
        path: ["address"],
        message: `Invalid ${val.chain} address format or checksum`,
      });
    }
    if (val.memo && val.memo.length > 0) {
      if (val.chain === "ripple" && !/^[0-9]{1,10}$/.test(val.memo)) {
        ctx.addIssue({
          code: "custom",
          path: ["memo"],
          message: "XRP destination tag must be numeric (0-4294967295)",
        });
      } else if (val.chain !== "ripple" && !MEMO_OPTIONAL.has(val.chain)) {
        ctx.addIssue({
          code: "custom",
          path: ["memo"],
          message: `${val.chain} does not accept a memo or destination tag`,
        });
      }
    }
  });
