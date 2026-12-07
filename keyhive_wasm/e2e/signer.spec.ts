import { test, expect } from "@playwright/test";
import { URL } from "./config";

const toSign = [1, 2, 3, 4, 5];

// A composite verifying key: ML-DSA-65 (1952 bytes), then an uncompressed
// P-384 point (97 bytes).
const VERIFYING_KEY_LENGTH = 2049;

// A composite signature: ML-DSA-65 (3309 bytes), then a DER ECDSA P-384
// signature (at most 104 bytes).
const ML_DSA_SIGNATURE_LENGTH = 3309;
const MAX_SIGNATURE_LENGTH = 3413;

test.beforeEach(async ({ page }) => {
  await page.goto(URL);
  await page.waitForFunction(() => !!window.keyhive);
});

test.describe("Signer", async () => {
  test.describe("Generic", async () => {
    test.describe("constructor", async () => {
      const scenario = async () => {
        const { Signer } = window.keyhive;
        const key = await Signer.generate();
        const variant = key.variant;
        const mlDsa = await crypto.subtle
          .generateKey({ name: "ML-DSA-65" }, false, ["sign", "verify"])
          .then(
            () => true,
            () => false,
          );
        return { key, variant, mlDsa };
      };

      test("initializes successfully", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.key).toBeDefined();
      });

      test("defaults to WebCrypto keys where WebCrypto has ML-DSA-65, else the wrapped signer", async ({
        page,
      }) => {
        const out = await page.evaluate(scenario);
        expect(out.variant).toBe(out.mlDsa ? "WEBCRYPTO" : "WRAPPED");
      });
    });
  });

  test.describe("Memory Signer", async () => {
    test.describe("constructor", async () => {
      const scenario = async () => {
        const { Signer } = window.keyhive;
        const key = Signer.generateMemory();
        return { key };
      };

      test("initializes successfully", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.key).toBeDefined();
      });
    });

    test.describe("verifyingKey", async () => {
      const scenario = async (input) => {
        const { Signer } = window.keyhive;
        const key = Signer.generateMemory();
        return { input, key, vKey: key.verifyingKey };
      };

      test("has a verifying key", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(Object.keys(out.vKey)).toHaveLength(VERIFYING_KEY_LENGTH);
      });
    });

    test.describe("trySign", async () => {
      const scenario = async (input) => {
        const { Signer } = window.keyhive;
        const key = Signer.generateMemory();
        const signed = await key.trySign(new Uint8Array(input.toSign));
        return { payload: signed.payload(), signature: signed.signature };
      };

      test("has a signature", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(out.signature).toBeDefined();
      });

      test("embeds the payload unchanged", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(Object.values(out.payload)).toStrictEqual(toSign);
      });
    });
  });

  test.describe("Wrapped Signer", async () => {
    test.describe("constructor", async () => {
      const scenario = async () => {
        const { Signer } = window.keyhive;
        const key = await Signer.generateWrapped();
        const parts = key.wrappedParts();
        const loaded = await Signer.fromWrapped(parts.wrappingKey, parts.wrappedSeed);
        return {
          variant: key.variant,
          sameKey:
            loaded.verifyingKey.toString() === key.verifyingKey.toString(),
          extractable: parts.wrappingKey.extractable,
        };
      };

      test("is the wrapped variant", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.variant).toBe("WRAPPED");
      });

      test("loads from its stored parts", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.sameKey).toBe(true);
      });

      test("keeps its wrapping key non-extractable", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.extractable).toBe(false);
      });
    });

    test.describe("verifyingKey", async () => {
      const scenario = async () => {
        const { Signer } = window.keyhive;
        const key = await Signer.generateWrapped();
        return { length: key.verifyingKey.length };
      };

      test("is a composite verifying key", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.length).toBe(VERIFYING_KEY_LENGTH);
      });
    });

    test.describe("trySign", async () => {
      const scenario = async (input) => {
        const { Signer } = window.keyhive;
        const key = await Signer.generateWrapped();
        const signed = await key.trySign(new Uint8Array(input.toSign));
        return {
          payload: signed.payload(),
          signatureLength: signed.signature.length,
        };
      };

      test("has a composite signature", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(out.signatureLength).toBeGreaterThan(ML_DSA_SIGNATURE_LENGTH);
        expect(out.signatureLength).toBeLessThanOrEqual(MAX_SIGNATURE_LENGTH);
      });

      test("embeds the payload unchanged", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(Object.values(out.payload)).toStrictEqual(toSign);
      });
    });

    test.describe("fromWrapped", async () => {
      const scenario = async () => {
        const { Signer } = window.keyhive;
        const mine = (await Signer.generateWrapped()).wrappedParts();
        const theirs = (await Signer.generateWrapped()).wrappedParts();
        try {
          await Signer.fromWrapped(theirs.wrappingKey, mine.wrappedSeed);
          return { refused: false };
        } catch {
          return { refused: true };
        }
      };

      test("refuses a seed under another key", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.refused).toBe(true);
      });
    });
  });
  test.describe("WebCrypto Signer", async () => {
    const scenario = async (input) => {
      const { Signer, SignedBytes } = window.keyhive;
      let key;
      try {
        key = await Signer.generateWebCrypto();
      } catch {
        return { supported: false };
      }
      const keys = key.webCryptoKeys();
      const loaded = Signer.fromWebCrypto(keys.mlDsaKey, keys.ecdsaKey, key.verifyingKey);
      const signed = await loaded.trySign(new Uint8Array(input.toSign));
      const exportable = await Promise.all(
        [
          ["raw-seed", keys.mlDsaKey],
          ["pkcs8", keys.ecdsaKey],
        ].map(([format, k]) =>
          crypto.subtle.exportKey(format, k).then(
            () => true,
            () => false,
          ),
        ),
      );
      return {
        supported: true,
        variant: key.variant,
        extractable: [keys.mlDsaKey.extractable, keys.ecdsaKey.extractable],
        exportable,
        sameKey: loaded.verifyingKey.toString() === key.verifyingKey.toString(),
        verifyingKeyLength: key.verifyingKey.length,
        verified: SignedBytes.fromBytes(signed.toBytes()).verify(),
        signatureLength: signed.signature.length,
      };
    };

    test("signs with two non-extractable WebCrypto keys", async ({ page }) => {
      const out = await page.evaluate(scenario, { toSign });
      test.skip(!out.supported, "this browser's WebCrypto has no ML-DSA-65");
      expect(out.variant).toBe("WEBCRYPTO");
      expect(out.extractable).toStrictEqual([false, false]);
      expect(out.exportable).toStrictEqual([false, false]);
      expect(out.sameKey).toBe(true);
      expect(out.verifyingKeyLength).toBe(VERIFYING_KEY_LENGTH);
      expect(out.verified).toBe(true);
      expect(out.signatureLength).toBeGreaterThan(ML_DSA_SIGNATURE_LENGTH);
      expect(out.signatureLength).toBeLessThanOrEqual(MAX_SIGNATURE_LENGTH);
    });
  });
});
