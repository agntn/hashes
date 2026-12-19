import { FixedHash } from "../core/fixed-hash.ts";
import { MURMUR_VARIANTS, murmur, type MurmurParameters } from "../core/murmur.ts";
import type { HashOptions } from "../core/types.ts";

/** MurmurHash options, including encoding and rounds. */
export type MurmurOptions = HashOptions & MurmurParameters;

/** MurmurHash1, MurmurHash2 and MurmurHash3 under one key. */
export class Murmur extends FixedHash<MurmurOptions> {
  static readonly key = "murmur";
  protected readonly about = {
    label: "MurmurHash",
    description:
      "MurmurHash for hash tables and partitioning, from Kafka's MurmurHash2 to MurmurHash3",
    family: "MurmurHash",
    category: "non-cryptographic",
    digestLength: 4,
    securityNote: "NOT for security. A seed is not a secret key.",
  } as const;
  protected override readonly options = [
    {
      name: "variant",
      type: "string",
      required: false,
      default: MURMUR_VARIANTS[0],
      choices: MURMUR_VARIANTS,
      description: `MurmurHash variant: ${MURMUR_VARIANTS.join(", ")} (default: ${MURMUR_VARIANTS[0]})`,
    },
    {
      name: "seed",
      type: "number",
      required: false,
      default: 0,
      description: "Unsigned seed, 64 bits for 64a and 64b, 32 bits otherwise",
    },
  ] as const;

  /**
   * Hashes the bytes in the selected variant.
   * @param bytes - Input bytes.
   * @param options - Variant and seed.
   * @returns {Uint8Array} The digest.
   */
  protected digest(bytes: Uint8Array, options?: Readonly<MurmurOptions>): Uint8Array {
    return murmur(bytes, options);
  }

  /**
   * Keeps the variant and seed together, even at their defaults.
   * @param options - Caller's options.
   * @returns {Record<string, unknown>} The recipe.
   */
  protected override reported(options?: Readonly<MurmurOptions>): Record<string, unknown> {
    return { variant: options?.variant ?? MURMUR_VARIANTS[0], seed: options?.seed ?? 0 };
  }
}
