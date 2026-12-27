#!/usr/bin/env node
"use strict";

const { main } = require("../lib/cli");

main(process.argv.slice(2)).then(
  (code) => {
    process.exit(typeof code === "number" ? code : 0);
  },
  (err) => {
    const message = err && err.message ? err.message : String(err);
    process.stderr.write("beacon-firewall: " + message + "\n");
    process.exit(1);
  }
);
