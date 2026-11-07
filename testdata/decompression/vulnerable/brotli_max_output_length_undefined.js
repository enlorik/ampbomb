const zlib = require("zlib");

async function decompressStream(response) {
  const chunks = [];
  for await (const chunk of response.body) {
    // maxOutputLength is present but set to undefined - no bound is
    // actually applied, this is not a real cap.
    chunks.push(zlib.brotliDecompressSync(chunk, { maxOutputLength: undefined }));
  }
  return Buffer.concat(chunks);
}

module.exports = { decompressStream };
