const yaml = require("js-yaml");

const notyaml = { load: (raw) => JSON.parse(raw) };

function parseConfig(raw) {
  return notyaml.load(raw);
}

module.exports = { parseConfig };
