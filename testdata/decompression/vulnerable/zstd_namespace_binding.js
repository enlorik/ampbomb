const zstd = require("@mongodb-js/zstd");

async function decompressStream(chunks) {
  const results = [];
  for (const chunk of chunks) {
    results.push(await zstd.decompress(chunk));
  }
  return Buffer.concat(results);
}

module.exports = { decompressStream };
