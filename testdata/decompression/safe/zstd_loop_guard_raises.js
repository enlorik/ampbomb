const { decompress } = require("@mongodb-js/zstd");

const MAX_OUTPUT_SIZE = 32 * 1024 * 1024;

async function decompressStream(chunks) {
  const results = [];
  let total = 0;
  for (const chunk of chunks) {
    const data = await decompress(chunk);
    total += data.length;
    if (total > MAX_OUTPUT_SIZE) {
      throw new Error("decompressed output exceeds the size cap");
    }
    results.push(data);
  }
  return Buffer.concat(results);
}

module.exports = { decompressStream };
