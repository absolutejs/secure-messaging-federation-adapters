import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas", () => {
  test("settings are a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  test("settings validate with typebox 1.x", () => {
    expect(Value.Check(manifest.settings, {})).toBe(true);
    expect(
      Value.Check(manifest.settings, { maximumMessagesPerReceive: 0 }),
    ).toBe(false);
  });

  test("every tool input is a typebox 1.x object or union schema", () => {
    for (const [name, tool] of Object.entries(manifest.tools ?? {})) {
      expect({
        tool: name,
        typebox: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
      }).toEqual({ tool: name, typebox: true });
    }
  });
});
