#!/usr/bin/env node
// recheck ships as a library with no CLI entrypoint of its own (unlike
// redos-detector, which this file replaces) - this is a thin wrapper that
// just calls its check() and prints the JSON it returns, so Python can
// still shell out to it the same way. All automaton/fuzz analysis below is
// recheck's, not ours.
import { check } from "recheck";

const [source, flags, timeoutMsArg] = process.argv.slice(2);
const timeout = timeoutMsArg ? Number(timeoutMsArg) : null;

const diagnostics = await check(source, flags ?? "", { timeout });
process.stdout.write(JSON.stringify(diagnostics));
