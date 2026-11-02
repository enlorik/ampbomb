const zlib = require("zlib");

async function decompressStream(response) {
  const chunks = [];
  for await (const chunk of response.body) {
    chunks.push(
      zlib.brotliDecompressSync(chunk, {
        params: {
          [zlib.constants.BROTLI_DECODER_PARAM_LARGE_WINDOW]: 1,
        },
      })
    );
  }
  return Buffer.concat(chunks);
}

module.exports = { decompressStream };
