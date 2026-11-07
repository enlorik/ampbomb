const zlib = require("zlib");

const MAX_OUTPUT_SIZE = 64 * 1024 * 1024;

async function decompressStream(response) {
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    const data = zlib.brotliDecompressSync(chunk);
    total += data.length;
    if (total > MAX_OUTPUT_SIZE) {
      break;
    }
    chunks.push(data);
  }
  return Buffer.concat(chunks);
}

module.exports = { decompressStream };
