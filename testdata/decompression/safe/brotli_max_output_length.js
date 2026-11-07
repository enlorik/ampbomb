const zlib = require("zlib");

async function decompressStream(response) {
  const chunks = [];
  for await (const chunk of response.body) {
    chunks.push(zlib.brotliDecompressSync(chunk, { maxOutputLength: 64 * 1024 * 1024 }));
  }
  return Buffer.concat(chunks);
}

module.exports = { decompressStream };
