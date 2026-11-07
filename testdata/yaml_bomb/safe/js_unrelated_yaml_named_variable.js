const yaml = require("some-other-config-lib");

function parseConfig(raw) {
  return yaml.load(raw);
}

module.exports = { parseConfig };
