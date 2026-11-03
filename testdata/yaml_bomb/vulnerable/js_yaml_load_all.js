const yaml = require("js-yaml");

function parseDocs(raw) {
  return yaml.loadAll(raw, (doc) => console.log(doc));
}

module.exports = { parseDocs };
