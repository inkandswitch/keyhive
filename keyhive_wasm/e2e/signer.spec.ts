import { test, expect } from "@playwright/test";
import { URL } from "./config";

const toSign = [1, 2, 3, 4, 5];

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
        return { key, variant };
      };

      test("initializes successfully", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.key).toBeDefined();
      });

      test("defaults to the wrapped signer", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.variant).toBe("WRAPPED");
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
        expect(Object.keys(out.vKey)).toHaveLength(1952);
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

      test("is an ML-DSA-65 verifying key", async ({ page }) => {
        const out = await page.evaluate(scenario);
        expect(out.length).toBe(1952);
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

      test("has an ML-DSA-65 signature", async ({ page }) => {
        const out = await page.evaluate(scenario, { toSign });
        expect(out.signatureLength).toBe(3309);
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
});
