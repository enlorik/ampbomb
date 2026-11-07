const zlib = require("zlib");

async function decompressStream(response) {
  const chunks = [];
  for await (const chunk of response.body) {
    chunks.push(zlib.brotliDecompressSync(chunk));
  }
  return Buffer.concat(chunks);
}

module.exports = { decompressStream };
