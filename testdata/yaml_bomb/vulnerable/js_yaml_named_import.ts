import { load } from "js-yaml";

export function parseConfig(raw: string): unknown {
  return load(raw);
}
