#!/usr/bin/env node
import { runCli } from '../src/index.mjs';

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    console.error('[ai-security-guidance] Fatal error:', err?.message || err);
    process.exitCode = 1;
  });
