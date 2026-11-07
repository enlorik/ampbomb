const yaml = require("js-yaml");

const removeQuotes = /'/g;

function parseConfig(raw) {
  return yaml.load(raw.replace(removeQuotes, ""));
}

module.exports = { parseConfig };
