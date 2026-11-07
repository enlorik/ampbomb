const { load } = require("js-yaml");

function parseConfig(raw) {
  return load(raw);
}

module.exports = { parseConfig };
