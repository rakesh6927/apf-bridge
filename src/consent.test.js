import { test } from "node:test";
import assert from "node:assert/strict";
import { answer, canAlways, secondsLeft } from "./consent.js";

const card = { can_always: true, destructive: false, udid: "emulator-5554", package: null };

test("allow always is off for destructive or unsavable cards", () => {
  assert.equal(canAlways({ ...card, destructive: true }, false, true), false);
  assert.equal(canAlways({ ...card, can_always: false }, false, true), false);
});

test("allow always never covers any device and any package", () => {
  assert.equal(canAlways(card, false, false), true);
  assert.equal(canAlways(card, true, false), false);
  assert.equal(canAlways({ ...card, package: "a.b" }, true, false), true);
});

test("answers match the Rust enum", () => {
  assert.deepEqual(answer("once"), { choice: "once" });
  assert.deepEqual(answer("always", true, false), {
    choice: "always",
    any_device: true,
    any_package: false,
  });
});

test("countdown stops at zero", () => {
  assert.equal(secondsLeft(1000, 60000, 1000), 60);
  assert.equal(secondsLeft(1000, 60000, 99999), 0);
});
