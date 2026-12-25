// SPDX-License-Identifier: GPL-3.0-or-later
// The time helpers of static/app.js, run with node --test (the rest of app.js needs a page).
"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { humanDuration, formatTime } = require("../static/app.js");

test("humanDuration reads like the Go helper", () => {
  const s = 1000;
  const m = 60 * s;
  const h = 60 * m;
  const d = 24 * h;
  for (const [ms, want] of [
    [0, "0s"],
    [59 * s, "59s"],
    [m, "1m"],
    [59 * m + 59 * s, "59m"],
    [h, "1h"],
    [h + 59 * m, "1h 59m"],
    [47 * h, "47h"],
    [48 * h, "2d"],
    [3 * d + 5 * h, "3d 5h"],
    [8 * d + 5 * h, "8d"],
    [-90 * s, "1m"],
  ]) {
    assert.strictEqual(humanDuration(ms), want, `humanDuration(${ms})`);
  }
});

test("formatTime: relative modes and an ended countdown", () => {
  const now = new Date("2026-12-25T12:00:00Z");
  const past = new Date("2026-12-25T11:57:00Z");
  const future = new Date("2026-12-25T12:24:30Z");
  assert.strictEqual(formatTime(past, "ago", now, "en-GB"), "3m ago");
  assert.strictEqual(formatTime(future, "ago", now, "en-GB"), "just now");
  assert.strictEqual(formatTime(future, "left", now, "en-GB"), "24m left");
  assert.strictEqual(formatTime(past, "left", now, "en-GB"), "ended");
  assert.strictEqual(formatTime(future, "in", now, "en-GB"), "in 24m");
  assert.strictEqual(formatTime(past, "in", now, "en-GB"), "now");
  assert.match(formatTime(past, "clockago", now, "en-GB"), /^\d\d:\d\d \(3m ago\)$/);
  assert.match(formatTime(future, "clockleft", now, "en-GB"), /\(24m left\)$/);
});
