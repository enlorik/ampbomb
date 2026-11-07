import { load } from "js-yaml";

const obj = { load: JSON.parse };

function parseConfig(raw) {
  return obj.load(raw);
}

module.exports = { parseConfig };
