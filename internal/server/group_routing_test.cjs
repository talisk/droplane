const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const template = (name) => readFileSync(__dirname + "/ui/templates/" + name + ".html", "utf8");
const routing = template("device_routing").split('{{define "device-routing"}}')[1].split("{{end}}")[0];
for (const [ua, expected] of [
  ["iPhone OS 13_7", false], ["iPhone OS 14_0", true], ["iPhone OS 15_7", true],
  ["iPhone OS 16_6_1", true], ["iPhone OS 16_6_2", false], ["iPhone OS 16_7", false],
  ["iPad; CPU OS 16_7_1", false], ["iPhone OS 17_0", true], ["iPhone OS 17_0_1", false],
  ["iPhone OS 18_6 Version/26.0", false], ["Macintosh; Intel Mac OS X 10_15 Version/17.0", false],
  ["iPhone Version/16.1", false], ["Android 16", false],
]) {
  test(ua, () => {
    const ctx = { ua, navigator: { maxTouchPoints: 5 } };
    runInNewContext(routing, ctx);
    assert.equal(ctx.trollEligible, expected);
  });
}
